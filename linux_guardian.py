#!/usr/bin/env python3
"""tuxmend（Linux 安全管家）：初始化 / 清理 / 监控 / 更新 / DNS / 网络诊断与证书检查 / 磁盘 / 体检 / 登录检测 / 开机自启 / 告警推送 / 网页面板 / 多机 / 端口 / 安全组 / 优化 / 换源 / 时区主机名 / systemd 服务 / SSH 加固 / 常见安全防护 / 完整卸载。

声明：不是杀毒软件，不保证绝对安全；默认 dry-run，改前备份；
域名诊断默认仅连接公网标准 Web 端口，其他地址和端口需明确授权。端口扫描仅限自有机器；云安全组责任在用户；数据只在本机。

APT 安全安装需系统 python3-apt。所有会改系统的动作默认 dry-run，
必须显式加 --apply 才会执行；改配置文件前自动备份。
"""
from __future__ import annotations

import argparse
import base64
import calendar
import datetime
import errno
import glob
import grp
import hashlib
import importlib.util
import ipaddress
import json
import math
import os
import platform
import pwd
import queue
import re
import secrets
import shlex
import shutil
import socket
import ssl
import stat
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

VERSION = "0.8.0"


def run(cmd, timeout=15, *, stdout=subprocess.PIPE):
    """只接受 argv 列表，禁止把字符串交给 shell，避免拼接注入。"""
    if not isinstance(cmd, (list, tuple)) or not cmd:
        return 1, "", "内部错误：命令必须是非空参数列表"
    if not all(isinstance(x, str) for x in cmd):
        return 1, "", "内部错误：命令参数必须是字符串"
    try:
        p = subprocess.run(list(cmd), stdout=stdout, stderr=subprocess.PIPE,
                           text=True, timeout=timeout)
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


def which_path(name):
    """解析可执行文件：先 PATH，再补查 /usr/sbin 与 /sbin。"""
    found = shutil.which(name)
    if found:
        return found
    for prefix in ("/usr/sbin", "/sbin", "/usr/bin", "/bin"):
        candidate = Path(prefix) / name
        try:
            if candidate.is_file() and os.access(candidate, os.X_OK):
                return str(candidate)
        except OSError:
            continue
    return None


def which(name):
    return which_path(name) is not None


def _sysctl_bin():
    return which_path("sysctl")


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
            pid_m = re.search(r"pid=(\d+)", line)
            if pid_m:
                try:
                    raw = Path(f"/proc/{pid_m.group(1)}/cmdline").read_bytes()
                    cmd0 = raw.split(b"\x00")[0].decode("utf-8", "ignore")
                    base = Path(cmd0).name if cmd0 else ""
                    if base:
                        proc = base
                except OSError:
                    pass
            ports.append({"proto": proto, "port": int(port_s), "process": proc})
    # 去重
    uniq = {(p["proto"], p["port"], p["process"]): p for p in ports}
    return sorted(uniq.values(), key=lambda x: (x["port"], x["proto"]))


def failed_services():
    if not which("systemctl") or not Path("/run/systemd/system").is_dir():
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


def _apt_lists_uninitialized():
    """APT 软件源索引是否为空/尚未 apt update。只读。"""
    lists = Path("/var/lib/apt/lists")
    if not lists.is_dir():
        return True
    try:
        names = os.listdir(lists)
    except OSError:
        return False
    useful = [n for n in names
              if n not in ("lock", "partial") and not n.startswith(".")]
    if not useful:
        return True
    index_like = [n for n in useful
                  if "Packages" in n or "Sources" in n or n.endswith("InRelease")
                  or n.endswith("Release")]
    return len(index_like) == 0


def pending_updates():
    pm = pkg_manager()
    if pm == "apt-get":
        if _apt_lists_uninitialized():
            return None
        pending, *_ = _apt_pending()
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
        "systemd": bool(which("systemctl") and Path("/run/systemd/system").is_dir()),
        "failed_services_note": (None if (which("systemctl") and Path("/run/systemd/system").is_dir())
                                 else "未运行 systemd，跳过失败服务检查"),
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
    live = str(config_path) == "/etc/ssh/sshd_config"
    if live and which("sshd"):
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
    port = _ssh_config_port(active, config_path)
    if port == 22:
        findings.append({"item": "SSH 端口", "status": "info",
                         "detail": "仍是默认端口 22，公网机器可改到 1024 以上端口降低扫描噪音"})
    elif port:
        findings.append({"item": "SSH 端口", "status": "ok",
                         "detail": f"当前端口 {port}"})
    empty = (active.get("permitemptypasswords") or "no").lower()
    if empty == "yes":
        findings.append({"item": "SSH 空密码", "status": "warn",
                         "detail": "PermitEmptyPasswords yes，必须立刻关掉"})
    else:
        findings.append({"item": "SSH 空密码", "status": "ok",
                         "detail": f"PermitEmptyPasswords={empty or 'no'}"})
    tries_raw = active.get("maxauthtries") or "6"
    try:
        tries = int(str(tries_raw).split()[0])
    except (TypeError, ValueError):
        tries = 6
    if tries > 5:
        findings.append({"item": "SSH 重试次数", "status": "warn",
                         "detail": f"MaxAuthTries={tries}，建议降到 3～5"})
    else:
        findings.append({"item": "SSH 重试次数", "status": "ok",
                         "detail": f"MaxAuthTries={tries}"})
    x11 = (active.get("x11forwarding") or "no").lower()
    if x11 == "yes":
        findings.append({"item": "SSH X11 转发", "status": "warn",
                         "detail": "X11Forwarding yes，服务器建议关闭"})
    else:
        findings.append({"item": "SSH X11 转发", "status": "ok",
                         "detail": f"X11Forwarding={x11 or 'no'}"})
    pubkey = (active.get("pubkeyauthentication") or "yes").lower()
    if pubkey == "no":
        findings.append({"item": "SSH 公钥登录", "status": "warn",
                         "detail": "PubkeyAuthentication no，密钥登录被关掉了"})
    else:
        findings.append({"item": "SSH 公钥登录", "status": "ok",
                         "detail": f"PubkeyAuthentication={pubkey or 'yes'}"})
    return findings


def _ssh_config_port(active, config_path="/etc/ssh/sshd_config"):
    raw = (active or {}).get("port")
    if raw:
        try:
            return int(str(raw).split()[0])
        except (TypeError, ValueError):
            pass
    try:
        for line in _sshd_config_lines(config_path):
            m = re.match(r"port\s+(\d+)", line, re.I)
            if m:
                return int(m.group(1))
    except OSError:
        pass
    return 22

# ================= SSH 加固 / 常见安全防护 / 路由转发 =================
SSH_BACKUP_DIR = Path("/var/lib/tuxmend/ssh-backups")
SSH_KEY_BACKUP_DIR = Path("/var/lib/tuxmend/ssh-key-backups")
SSH_CONFIG_PATH = Path("/etc/ssh/sshd_config")
SSH_SOCKET_DROPIN = Path("/etc/systemd/system/ssh.socket.d/99-tuxmend-port.conf")
SECURITY_SYSCTL_FILE = Path("/etc/sysctl.d/99-tuxmend-security.conf")
FAIL2BAN_JAIL_FILE = Path("/etc/fail2ban/jail.d/tuxmend-sshd.local")
FORWARD_SYSCTL_FILE = Path("/etc/sysctl.d/99-tuxmend-forward.conf")
BBR_MODULES_FILE = Path("/etc/modules-load.d/tuxmend-bbr.conf")
NOFILE_LIMITS_FILE = Path("/etc/security/limits.d/99-tuxmend-nofile.conf")
NOFILE_SYSTEMD_FILE = Path("/etc/systemd/system.conf.d/99-tuxmend-nofile.conf")
SECURITY_SYSCTL_STATE = Path("/var/lib/tuxmend/security-sysctl.json")
FORWARD_SYSCTL_STATE = Path("/var/lib/tuxmend/forward-sysctl.json")
_SSH_SKIP_LOGIN_NAMES = {"sync", "halt", "shutdown", "nova"}
_SSH_MANAGED_BEGIN = "# BEGIN tuxmend ssh hardening"
_SSH_MANAGED_END = "# END tuxmend ssh hardening"
_SSH_KEY_TYPES = (
    "ssh-ed25519", "ssh-rsa",
    "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com",
)
_SSH_USER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]{0,31}\$?$")
_NOLOGIN_SHELLS = {
    "/usr/sbin/nologin", "/sbin/nologin", "/bin/false", "/usr/bin/false",
    "/bin/nologin", "/usr/bin/nologin",
}
_SSH_CLOUD_REMINDER = (
    "改完后请立刻另开一个新的 SSH 会话确认还能登录，旧会话先别断。"
    "云主机还要到阿里云/腾讯云/AWS/GCP 等控制台放行新端口，"
    "tuxmend 不会代改云安全组。"
)
SECURITY_NET_SYSCTL = {
    "net.ipv4.tcp_syncookies": "1",
    "net.ipv4.conf.all.rp_filter": "1",
    "net.ipv4.conf.default.rp_filter": "1",
    "net.ipv4.conf.all.accept_redirects": "0",
    "net.ipv4.conf.all.send_redirects": "0",
    "net.ipv4.conf.all.accept_source_route": "0",
    "net.ipv4.icmp_echo_ignore_broadcasts": "1",
}


def _ssh_live(config_path=None):
    path = Path(config_path or SSH_CONFIG_PATH)
    try:
        return path.resolve() == SSH_CONFIG_PATH.resolve()
    except OSError:
        return str(path) == str(SSH_CONFIG_PATH)


def _ssh_backup_root(backup_dir=None):
    return Path(backup_dir or SSH_BACKUP_DIR)


def parse_openssh_pubkey(line):
    """严格校验单行 OpenSSH 公钥，返回 type/blob/comment/fingerprint。"""
    if not isinstance(line, str):
        raise ValueError("公钥必须是字符串")
    if any(ord(ch) < 32 for ch in line):
        raise ValueError("公钥含换行或控制字符，已拒绝")
    raw = line.strip()
    if not raw or raw.startswith("#"):
        raise ValueError("公钥是空的")
    parts = raw.split()
    if len(parts) < 2:
        raise ValueError("公钥格式不对，需要：类型 + base64")
    key_type, blob_b64 = parts[0], parts[1]
    comment = " ".join(parts[2:]) if len(parts) > 2 else ""
    if key_type not in _SSH_KEY_TYPES:
        raise ValueError("不支持的公钥类型：" + key_type)
    if not re.fullmatch(r"[A-Za-z0-9+/=]+", blob_b64):
        raise ValueError("公钥 blob 不是合法 base64")
    try:
        blob = base64.b64decode(blob_b64, validate=True)
    except Exception as e:  # noqa: BLE001
        raise ValueError("公钥 blob 无法解码") from e
    if len(blob) < 8:
        raise ValueError("公钥 blob 太短")
    nlen = struct.unpack(">I", blob[:4])[0]
    if nlen <= 0 or 4 + nlen > len(blob):
        raise ValueError("公钥 blob 结构无效")
    try:
        embedded = blob[4:4 + nlen].decode("ascii")
    except UnicodeDecodeError as e:
        raise ValueError("公钥 blob 类型字段无效") from e
    if embedded != key_type:
        raise ValueError("公钥类型与 blob 不一致")
    fingerprint = "SHA256:" + base64.b64encode(
        hashlib.sha256(blob).digest()).decode("ascii").rstrip("=")
    canon = key_type + " " + blob_b64 + ((" " + comment) if comment else "")
    return {"type": key_type, "blob": blob_b64, "comment": comment,
            "fingerprint": fingerprint, "line": canon}


def _ssh_validate_user(user):
    name = str(user or "").strip()
    if not name or not _SSH_USER_RE.fullmatch(name) or "/" in name or ".." in name:
        raise ValueError("用户名不合法")
    return name


def _ssh_target_user(user=None):
    if user:
        return _ssh_validate_user(user)
    sudo_user = os.environ.get("SUDO_USER") or ""
    if sudo_user and sudo_user != "root":
        try:
            return _ssh_validate_user(sudo_user)
        except ValueError:
            pass
    return "root"


def _ssh_user_home(user, home=None):
    if home:
        return Path(home)
    try:
        return Path(pwd.getpwnam(user).pw_dir)
    except KeyError as e:
        raise ValueError(f"找不到用户 {user}") from e


def _ssh_login_users():
    users = []
    try:
        entries = pwd.getpwall()
    except Exception:  # noqa: BLE001
        return users
    for ent in entries:
        shell = ent.pw_shell or ""
        if shell in _NOLOGIN_SHELLS or shell.endswith("nologin") or shell.endswith("false"):
            continue
        if ent.pw_name in _SSH_SKIP_LOGIN_NAMES:
            continue
        if ent.pw_name != "root" and ent.pw_uid < 1000:
            continue
        users.append({"name": ent.pw_name, "uid": ent.pw_uid,
                      "home": ent.pw_dir, "shell": shell})
    users.sort(key=lambda x: (x["uid"] != 0, x["name"]))
    return users


def _unique_stamp():
    return time.strftime("%Y%m%d-%H%M%S-%f")


def _file_mode(path, default=0o644):
    try:
        p = Path(path)
        if p.exists() and not p.is_symlink():
            return stat.S_IMODE(p.stat().st_mode)
    except OSError:
        pass
    return default


def _ssh_read_auth_lines(path):
    p = Path(path)
    try:
        if not p.exists() or p.is_symlink() or not p.is_file():
            return []
        return p.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return []


def _ssh_parse_authorized_keys(path):
    keys = []
    p = Path(path)
    try:
        if not p.exists() or p.is_symlink() or not p.is_file():
            return keys
        text = p.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return keys
    idx = 0
    for line_no, raw in enumerate(text.splitlines()):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        tokens = line.split()
        type_at = next((i for i, tok in enumerate(tokens) if tok in _SSH_KEY_TYPES), None)
        if type_at is None:
            continue
        candidate = " ".join(tokens[type_at:])
        try:
            parsed = parse_openssh_pubkey(candidate)
        except ValueError:
            continue
        idx += 1
        parsed["index"] = idx
        parsed["line_no"] = line_no
        parsed["raw"] = raw
        keys.append(parsed)
    return keys


def _ssh_perm_audit(ssh_dir, auth_path):
    report = {"ssh_dir": str(ssh_dir), "authorized_keys": str(auth_path),
              "ssh_dir_mode": None, "authorized_keys_mode": None,
              "ok": True, "issues": []}
    try:
        if Path(ssh_dir).exists():
            mode = stat.S_IMODE(Path(ssh_dir).stat().st_mode)
            report["ssh_dir_mode"] = oct(mode)
            if mode != 0o700:
                report["ok"] = False
                report["issues"].append(f"{ssh_dir} 权限是 {oct(mode)}，应为 0700")
        if Path(auth_path).exists():
            mode = stat.S_IMODE(Path(auth_path).stat().st_mode)
            report["authorized_keys_mode"] = oct(mode)
            if mode != 0o600:
                report["ok"] = False
                report["issues"].append(f"{auth_path} 权限是 {oct(mode)}，应为 0600")
    except OSError as e:
        report["ok"] = False
        report["issues"].append(str(e))
    return report


def _ssh_service_unit():
    if which("systemctl"):
        for name in ("ssh", "sshd"):
            code, out, _ = run(["systemctl", "show", "-p", "LoadState", "--value",
                                f"{name}.service"])
            if code == 0 and (out or "").strip() == "loaded":
                return name
    if Path("/etc/debian_version").exists():
        return "ssh"
    return "sshd"


def _ssh_socket_info(deadline=None):
    info = {"unit": None, "enabled": False, "active": False, "listen": []}
    tool = _net_tool("systemctl") if deadline is not None else ("systemctl" if which("systemctl") else None)
    if not tool:
        return info

    def query(*args):
        timeout = min(1, _remaining(deadline)) if deadline is not None else 15
        return run([tool, *args], timeout=timeout)

    for unit in ("ssh.socket", "sshd.socket"):
        enabled = query("is-enabled", unit)[1] == "enabled"
        active = query("is-active", unit)[1] == "active"
        if not (enabled or active or query("cat", unit)[0] == 0):
            continue
        info.update(unit=unit, enabled=enabled, active=active)
        rc, listen, _ = query("show", "-p", "Listen", "--value", unit)
        ports = [int(v) for v in re.findall(r"(?:^|:|\s)(\d+)(?=\s+\(Stream\))", listen)] if not rc else []
        info["runtime"] = sorted(set(ports))
        dropin = SSH_SOCKET_DROPIN
        if dropin.is_file() and not dropin.is_symlink():
            try:
                for line in dropin.read_text(errors="ignore").splitlines():
                    m = re.match(r"\s*ListenStream\s*=\s*(\d+)\s*$", line)
                    if m:
                        ports.append(int(m.group(1)))
            except OSError:
                pass
        info["listen"] = sorted(set(ports))
        break
    return info


def _ssh_effective_ports(active=None, config_path=None):
    ports = set()
    sock = _ssh_socket_info()
    if sock.get("active") or sock.get("enabled"):
        ports.update(sock.get("listen") or [])
    raw = (active or {}).get("port")
    if raw:
        for tok in str(raw).split():
            if tok.isdigit():
                ports.add(int(tok))
    if not ports:
        ports.add(_ssh_config_port(active or {}, config_path or SSH_CONFIG_PATH))
    try:
        for item in listening_ports():
            if item.get("process") in ("sshd", "ssh") and item.get("proto") == "tcp":
                ports.add(int(item["port"]))
    except Exception:  # noqa: BLE001
        pass
    return sorted(p for p in ports if 1 <= p <= 65535)


def _ssh_list_backups(backup_dir=None):
    root = _ssh_backup_root(backup_dir)
    items = []
    if not root.is_dir():
        return items
    for child in sorted(root.iterdir(), reverse=True):
        if not child.is_dir() or child.is_symlink():
            continue
        meta = {}
        meta_path = child / "meta.json"
        if not meta_path.is_file():
            continue
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        items.append({"id": child.name, "path": str(child),
                      "created": meta.get("created") or child.name,
                      "files": meta.get("files") or []})
    return items


def _ssh_sudo_users():
    names = set()
    for group_name in ("sudo", "wheel", "admin"):
        try:
            grp_info = grp.getgrnam(group_name)
        except KeyError:
            continue
        names.update(grp_info.gr_mem)
        for ent in pwd.getpwall():
            if ent.pw_gid == grp_info.gr_gid and ent.pw_name != "root":
                names.add(ent.pw_name)
    for sudoers in [Path("/etc/sudoers"), *sorted(Path("/etc/sudoers.d").glob("*")
                                                 if Path("/etc/sudoers.d").is_dir() else [])]:
        if not sudoers.is_file() or sudoers.is_symlink():
            continue
        try:
            text = sudoers.read_text(errors="ignore")
        except OSError:
            continue
        for raw in text.splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or line.startswith("Defaults"):
                continue
            user = line.split()[0]
            if user.startswith("%") or user in ("root",):
                continue
            if _SSH_USER_RE.fullmatch(user):
                names.add(user)
    names.discard("root")
    return sorted(names)


def ssh_status(user=None, config_path=None, backup_dir=None, home=None):
    """只读：生效 SSH 配置、端口、密钥、备份与风险提示。"""
    target = _ssh_target_user(user)
    cfg = str(config_path or SSH_CONFIG_PATH)
    if not Path(cfg).exists():
        try:
            home_dir = _ssh_user_home(target, home)
            keys = _ssh_parse_authorized_keys(home_dir / ".ssh" / "authorized_keys")
        except (ValueError, OSError):
            keys = []
        return {
            "installed": False,
            "user": target,
            "users": _ssh_login_users(),
            "service": None,
            "socket": {"unit": None, "enabled": False, "active": False, "listen": []},
            "ports": [],
            "port": None,
            "settings": {},
            "keys": keys,
            "key_count": len(keys),
            "permissions": {},
            "backups": _ssh_list_backups(backup_dir),
            "risk_warnings": [],
            "config_error": None,
            "detail": "未安装 OpenSSH 服务",
            "sudo_users": _ssh_sudo_users(),
        }
    active, err = _sshd_effective_settings(cfg)
    sock = _ssh_socket_info() if _ssh_live(cfg) else {
        "unit": None, "enabled": False, "active": False, "listen": []}
    ports = _ssh_effective_ports(active, cfg) if active else []
    try:
        home_dir = _ssh_user_home(target, home)
    except ValueError as e:
        return {"error": str(e), "user": target}
    ssh_dir = home_dir / ".ssh"
    auth_path = ssh_dir / "authorized_keys"
    try:
        keys = _ssh_parse_authorized_keys(auth_path)
        perms = _ssh_perm_audit(ssh_dir, auth_path)
    except OSError:
        keys = []
        perms = {"ok": False, "issues": [f"无权读取 {auth_path}（试试 sudo）"]}
    warnings = []
    settings = active or {}
    pwd_auth = (settings.get("passwordauthentication") or "yes").lower()
    root_login = (settings.get("permitrootlogin") or "yes").lower()
    if pwd_auth != "no":
        warnings.append("密码登录仍开启，公网机器建议改密钥后再关")
    if root_login in ("yes", ""):
        warnings.append("PermitRootLogin 未限制")
    if (settings.get("permitemptypasswords") or "no").lower() == "yes":
        warnings.append("允许空密码，必须立刻关掉")
    if 22 in ports:
        warnings.append("仍在默认端口 22")
    if not keys:
        warnings.append(f"{target} 还没有可用公钥")
    if not perms.get("ok"):
        warnings.extend(perms.get("issues") or [])
    if err:
        warnings.append("读不到完整 SSH 配置：" + str(err))
    return {
        "installed": True,
        "detail": "已安装 OpenSSH 服务",
        "user": target,
        "users": _ssh_login_users(),
        "service": _ssh_service_unit() if _ssh_live(cfg) else "ssh",
        "socket": sock,
        "ports": ports,
        "port": ports[0] if ports else 22,
        "settings": {
            "port": ports[0] if ports else 22,
            "passwordauthentication": settings.get("passwordauthentication"),
            "kbdinteractiveauthentication": settings.get("kbdinteractiveauthentication")
            or settings.get("challengeresponseauthentication"),
            "permitrootlogin": settings.get("permitrootlogin"),
            "pubkeyauthentication": settings.get("pubkeyauthentication"),
            "permitemptypasswords": settings.get("permitemptypasswords"),
            "maxauthtries": settings.get("maxauthtries"),
            "x11forwarding": settings.get("x11forwarding"),
            "logingracetime": settings.get("logingracetime"),
        },
        "keys": keys,
        "key_count": len(keys),
        "permissions": perms,
        "backups": _ssh_list_backups(backup_dir),
        "risk_warnings": warnings,
        "config_error": err,
        "sudo_users": _ssh_sudo_users(),
    }


def _ssh_write_authorized_keys(auth_path, lines, uid, gid):
    path = Path(auth_path)
    if path.is_symlink():
        raise OSError(f"{path} 是符号链接，拒绝写入")
    text = "\n".join(lines)
    if lines:
        text += "\n"
    _atomic_write(path, text, mode=0o600)
    os.chmod(path, 0o600)
    try:
        os.chown(path, uid, gid)
    except OSError:
        if os.getuid() == 0:
            raise


def ssh_key_add(pubkey, user=None, apply=False, home=None, backup_dir=None):
    parsed = parse_openssh_pubkey(pubkey)
    target = _ssh_target_user(user)
    home_dir = _ssh_user_home(target, home)
    ssh_dir = home_dir / ".ssh"
    auth_path = ssh_dir / "authorized_keys"
    existing = _ssh_parse_authorized_keys(auth_path)
    dup = next((k for k in existing
                if k["type"] == parsed["type"] and k["blob"] == parsed["blob"]), None)
    result = {"applied": False, "user": target, "key": parsed, "duplicate": bool(dup),
              "plan": [], "error": None, "refused": False}
    if dup:
        result["plan"] = [f"{target} 已有相同公钥 {dup['fingerprint']}，不重复写入",
                          "仍会校正 ~/.ssh 0700 与 authorized_keys 0600"]
    else:
        result["plan"] = [f"写入 {auth_path}",
                          f"指纹 {parsed['fingerprint']}",
                          "创建 ~/.ssh 0700、authorized_keys 0600，并校正属主"]
    if not apply:
        result["hint"] = "dry-run，未执行。确认后加 --apply"
        return result
    if os.geteuid() != 0 and target != pwd.getpwuid(os.geteuid()).pw_name:
        result.update(refused=True, error="给其他用户加公钥需要 root")
        return result
    try:
        ent = pwd.getpwnam(target)
        uid, gid = ent.pw_uid, ent.pw_gid
    except KeyError:
        uid = os.geteuid()
        gid = os.getegid()
    try:
        if ssh_dir.is_symlink():
            raise OSError(f"{ssh_dir} 是符号链接，拒绝写入")
        ssh_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(ssh_dir, 0o700)
        try:
            os.chown(ssh_dir, uid, gid)
        except OSError:
            if os.getuid() == 0:
                raise
        if auth_path.exists() and not dup:
            bak_root = Path(backup_dir or SSH_KEY_BACKUP_DIR)
            bak_root.mkdir(parents=True, exist_ok=True)
            stamp = _unique_stamp()
            dest = bak_root / f"authorized_keys.{target}.{stamp}"
            shutil.copy2(auth_path, dest)
        lines = _ssh_read_auth_lines(auth_path)
        if not dup:
            lines.append(parsed["line"])
        _ssh_write_authorized_keys(auth_path, lines, uid, gid)
        result["applied"] = True
        result["permissions"] = _ssh_perm_audit(ssh_dir, auth_path)
        result["keys"] = _ssh_parse_authorized_keys(auth_path)
    except (OSError, ValueError) as e:
        result["error"] = str(e)
    return result


def _ssh_match_key(keys, selector):
    raw = str(selector or "").strip()
    if not raw:
        raise ValueError("需要公钥编号或指纹前缀")
    if raw.isdigit():
        idx = int(raw)
        hit = next((k for k in keys if k["index"] == idx), None)
        if not hit:
            raise ValueError(f"没有编号为 {idx} 的公钥")
        return hit
    needle = raw[7:] if raw.upper().startswith("SHA256:") else raw
    hits = [k for k in keys if k["fingerprint"].split(":", 1)[-1].startswith(needle)
            or k["fingerprint"].startswith(raw)]
    if not hits:
        raise ValueError("没有匹配该指纹的公钥")
    if len(hits) > 1:
        raise ValueError("指纹前缀匹配到多把钥匙，请写更长一点")
    return hits[0]


def ssh_key_remove(selector, user=None, force=False, apply=False, home=None,
                   config_path=None, backup_dir=None):
    target = _ssh_target_user(user)
    home_dir = _ssh_user_home(target, home)
    auth_path = home_dir / ".ssh" / "authorized_keys"
    keys = _ssh_parse_authorized_keys(auth_path)
    chosen = _ssh_match_key(keys, selector)
    status = ssh_status(user=target, config_path=config_path, backup_dir=backup_dir,
                        home=home)
    pwd_auth = str((status.get("settings") or {}).get("passwordauthentication") or "yes").lower()
    remain = [k for k in keys if k["index"] != chosen["index"]]
    result = {"applied": False, "user": target, "removed": chosen, "plan": [
        f"删除 {target} 的公钥 #{chosen['index']} {chosen['fingerprint']}"
    ], "error": None, "refused": False, "force": bool(force)}
    if pwd_auth == "no" and not remain and not force:
        result.update(refused=True, error=(
            "密码登录已关闭，删掉最后一把公钥会把自己锁在门外。"
            "确认有其他入口后再加 --force"))
        return result
    if not apply:
        result["hint"] = "dry-run，未执行。确认后加 --apply"
        return result
    if os.geteuid() != 0 and target != pwd.getpwuid(os.geteuid()).pw_name:
        result.update(refused=True, error="删除其他用户公钥需要 root")
        return result
    try:
        ent = pwd.getpwnam(target)
        uid, gid = ent.pw_uid, ent.pw_gid
    except KeyError:
        uid, gid = os.geteuid(), os.getegid()
    try:
        if auth_path.exists():
            bak_root = Path(backup_dir or SSH_KEY_BACKUP_DIR)
            bak_root.mkdir(parents=True, exist_ok=True)
            stamp = _unique_stamp()
            dest = bak_root / f"authorized_keys.{target}.{stamp}"
            shutil.copy2(auth_path, dest)
        raw_lines = _ssh_read_auth_lines(auth_path)
        drop_at = chosen.get("line_no")
        kept = [ln for i, ln in enumerate(raw_lines) if i != drop_at]
        _ssh_write_authorized_keys(auth_path, kept, uid, gid)
        result["applied"] = True
        result["keys"] = remain
    except OSError as e:
        result["error"] = str(e)
    return result


def _sshd_dropin_files(config_path):
    files = []
    path = Path(config_path)
    try:
        text = path.read_text(errors="ignore")
    except OSError:
        return files
    base = str(path.parent)
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if parts[0].lower() == "include" and len(parts) == 2:
            files.extend(_sshd_include_files(parts[1], base))
        if parts[0].lower() == "match":
            break
    return files


def _sshd_strip_managed(text):
    out = []
    skipping = False
    for raw in text.splitlines():
        if raw.strip() == _SSH_MANAGED_BEGIN:
            skipping = True
            continue
        if raw.strip() == _SSH_MANAGED_END:
            skipping = False
            continue
        if not skipping:
            out.append(raw)
    return "\n".join(out) + ("\n" if text.endswith("\n") or text else "")


def _sshd_comment_keys(text, keys):
    keys = {k.lower() for k in keys}
    out = []
    in_match = False
    for raw in text.splitlines():
        stripped = raw.strip()
        low = stripped.lower()
        if low.startswith("match "):
            in_match = True
        if (not in_match and stripped and not stripped.startswith("#")
                and stripped.split(None, 1)[0].lower() in keys):
            out.append("# tuxmend disabled: " + raw)
            continue
        out.append(raw)
    return "\n".join(out) + ("\n" if text.endswith("\n") or text else "")


def apply_sshd_settings(config_path, settings):
    """按 first-match-wins 写入托管块，并注释主文件/drop-in 里会抢先生效的旧指令。"""
    path = Path(config_path)
    if path.is_symlink():
        raise OSError(f"{path} 是符号链接，拒绝写入")
    original = path.read_text(encoding="utf-8", errors="ignore") if path.exists() else ""
    keys = set(settings)
    body = _sshd_comment_keys(_sshd_strip_managed(original), keys)
    block = [_SSH_MANAGED_BEGIN, MANAGED_MARKER + " ssh hardening"]
    pretty = {
        "port": "Port",
        "passwordauthentication": "PasswordAuthentication",
        "kbdinteractiveauthentication": "KbdInteractiveAuthentication",
        "challengeresponseauthentication": "ChallengeResponseAuthentication",
        "permitrootlogin": "PermitRootLogin",
        "pubkeyauthentication": "PubkeyAuthentication",
        "permitemptypasswords": "PermitEmptyPasswords",
        "maxauthtries": "MaxAuthTries",
        "x11forwarding": "X11Forwarding",
        "logingracetime": "LoginGraceTime",
    }
    for key, value in settings.items():
        block.append(f"{pretty.get(key, key)} {value}")
    block.append(_SSH_MANAGED_END)
    new_text = "\n".join(block) + "\n" + body.lstrip("\n")
    if not new_text.endswith("\n"):
        new_text += "\n"
    path.parent.mkdir(parents=True, exist_ok=True)
    _atomic_write(path, new_text, mode=_file_mode(path, 0o644))
    changed = [str(path)]
    for dropin in _sshd_dropin_files(path):
        if dropin.is_symlink() or not dropin.is_file():
            continue
        old = dropin.read_text(encoding="utf-8", errors="ignore")
        updated = _sshd_comment_keys(old, keys)
        if updated != old:
            _atomic_write(dropin, updated, mode=_file_mode(dropin, 0o600))
            changed.append(str(dropin))
    return changed


def _ssh_port_in_use_by_other(port):
    try:
        rows = listening_ports()
    except Exception:  # noqa: BLE001
        rows = []
    for item in rows:
        if int(item.get("port") or 0) != int(port):
            continue
        proc = (item.get("process") or "").lower()
        if proc and proc not in ("sshd", "ssh", "systemd"):
            return proc
        if not proc:
            return "unknown"
    return None


def _ssh_open_firewall(port):
    notes = []
    if which("ufw"):
        _, status, _ = run(["ufw", "status"])
        if "status: active" in (status or "").lower():
            code, out, err = run(["ufw", "allow", f"{port}/tcp"])
            notes.append({"step": f"ufw allow {port}/tcp", "code": code,
                          "output": (out or err)[-200:]})
    if which("firewall-cmd"):
        state = run(["firewall-cmd", "--state"])[1]
        if (state or "").strip() == "running":
            code, out, err = run(["firewall-cmd", "--permanent", f"--add-port={port}/tcp"])
            notes.append({"step": f"firewalld add {port}", "code": code,
                          "output": (out or err)[-200:]})
            code, out, err = run(["firewall-cmd", "--reload"])
            notes.append({"step": "firewall-cmd --reload", "code": code,
                          "output": (out or err)[-200:]})
    return notes


def _ssh_copy_backup(src, dest):
    src, dest = Path(src), Path(dest)
    if src.exists() and not src.is_symlink() and src.is_file():
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dest)
        return True
    return False


def _ssh_make_backup(config_path, backup_dir=None, extra_files=None, socket_dropin=None):
    root = _ssh_backup_root(backup_dir)
    root.mkdir(parents=True, exist_ok=True)
    stamp = _unique_stamp()
    bundle = root / stamp
    if bundle.exists():
        stamp = stamp + "-" + secrets.token_hex(2)
        bundle = root / stamp
    bundle.mkdir(parents=True, exist_ok=False)
    files = []
    mapping = []
    cfg = Path(config_path)
    if _ssh_copy_backup(cfg, bundle / "sshd_config"):
        files.append(str(cfg))
        mapping.append({"src": str(cfg), "bak": "sshd_config"})
    for dropin in _sshd_dropin_files(cfg):
        rel = "dropins/" + dropin.name
        if _ssh_copy_backup(dropin, bundle / rel):
            files.append(str(dropin))
            mapping.append({"src": str(dropin), "bak": rel})
    drop = Path(socket_dropin or SSH_SOCKET_DROPIN)
    existed = drop.exists()
    if existed:
        _ssh_copy_backup(drop, bundle / "ssh.socket.d" / drop.name)
        files.append(str(drop))
        mapping.append({"src": str(drop), "bak": "ssh.socket.d/" + drop.name})
    for extra in extra_files or []:
        p = Path(extra)
        rel = "extra/" + p.name
        if _ssh_copy_backup(p, bundle / rel):
            files.append(str(p))
            mapping.append({"src": str(p), "bak": rel})
    meta = {"created": stamp, "files": files, "mapping": mapping,
            "socket_dropin_existed": existed, "socket_dropin": str(drop),
            "config_path": str(cfg)}
    _atomic_write(bundle / "meta.json", json.dumps(meta, ensure_ascii=False, indent=2),
                  mode=0o600)
    return stamp, bundle, meta


def _ssh_restore_bundle(bundle, config_path=None, socket_dropin=None):
    bundle = Path(bundle)
    meta = json.loads((bundle / "meta.json").read_text(encoding="utf-8"))
    restored = []
    for item in meta.get("mapping") or []:
        src = Path(item["src"])
        bak = bundle / item["bak"]
        if bak.is_file():
            src.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(bak, src)
            restored.append(str(src))
    drop = Path(socket_dropin or meta.get("socket_dropin") or SSH_SOCKET_DROPIN)
    if not meta.get("socket_dropin_existed") and drop.exists() and not drop.is_symlink():
        try:
            text = drop.read_text(errors="ignore")
        except OSError:
            text = ""
        if MANAGED_MARKER in text or "tuxmend" in text:
            drop.unlink()
            restored.append(str(drop) + " (removed)")
    return restored, meta


def _ssh_validate_and_reload(config_path, live, service, socket_info):
    cfg = Path(config_path)
    cmd = ["sshd", "-t"] if live else ["sshd", "-t", "-f", str(cfg)]
    if which("sshd"):
        code, out, err = run(cmd, timeout=15)
        if code != 0:
            return False, (err or out or "sshd -t 失败")
    elif live:
        return False, "找不到 sshd，无法校验配置"
    if not live:
        return True, "非系统配置，跳过 reload"
    unit = service or _ssh_service_unit()
    if socket_info.get("active") or socket_info.get("enabled"):
        run(["systemctl", "daemon-reload"], timeout=30)
        sock_unit = socket_info.get("unit") or "ssh.socket"
        code, out, err = run(["systemctl", "restart", sock_unit], timeout=30)
        if code != 0:
            return False, (err or out or f"重启 {sock_unit} 失败")
    code, out, err = run(["systemctl", "reload", unit], timeout=30)
    if code != 0:
        code, out, err = run(["systemctl", "restart", unit], timeout=30)
        if code != 0:
            return False, (err or out or f"重载 {unit} 失败")
    return True, "已校验并重载 SSH"


def _yesno(value):
    return "yes" if value else "no"


def ssh_harden(port=None, password_auth=None, permit_root_login=None,
               pubkey_auth=None, permit_empty_passwords=None, max_auth_tries=None,
               x11_forwarding=None, login_grace_time=None, open_firewall=None,
               user=None, force=False, apply=False, config_path=None,
               backup_dir=None, socket_dropin=None, home=None):
    cfg = Path(config_path or SSH_CONFIG_PATH)
    live = _ssh_live(cfg)
    target = _ssh_target_user(user)
    status = ssh_status(user=target, config_path=str(cfg), backup_dir=backup_dir,
                        home=home)
    result = {"applied": False, "plan": [], "results": [], "error": None,
              "refused": False, "reminder": _SSH_CLOUD_REMINDER,
              "status": status, "force": bool(force)}
    if status.get("installed") is False:
        result.update(refused=True, error="未安装 OpenSSH 服务")
        return result
    settings = {}
    current_port = status.get("port") or 22
    if port is not None:
        try:
            port = int(port)
        except (TypeError, ValueError):
            result.update(refused=True, error="端口必须是整数")
            return result
        if port != 22 and not (1024 <= port <= 65535):
            result.update(refused=True, error="SSH 端口只接受 22 或 1024..65535")
            return result
        other = _ssh_port_in_use_by_other(port) if live else None
        if other and port != current_port:
            result.update(refused=True, error=f"端口 {port} 已被非 sshd 进程占用：{other}")
            return result
        settings["port"] = str(port)
        result["plan"].append(f"SSH 端口 {current_port} → {port}")
    if password_auth is not None:
        if password_auth is False:
            keys = status.get("keys") or []
            root_keys = keys
            if target != "root":
                try:
                    root_status = ssh_status(user="root", config_path=str(cfg),
                                             backup_dir=backup_dir)
                    root_keys = root_status.get("keys") or []
                except Exception:  # noqa: BLE001
                    root_keys = []
            if not keys and not root_keys and not force:
                result.update(refused=True, error=(
                    "关闭密码登录前，目标用户或 root 的 authorized_keys 里至少要有一把有效公钥。"
                    "先 tmd ssh add-key，或确认风险后加 --force"))
                return result
            settings["passwordauthentication"] = "no"
            settings["kbdinteractiveauthentication"] = "no"
            settings["challengeresponseauthentication"] = "no"
            result["plan"].append("关闭密码登录和键盘交互认证")
        else:
            settings["passwordauthentication"] = "yes"
            result["plan"].append("重新打开密码登录")
    if permit_root_login is not None:
        val = str(permit_root_login).strip().lower()
        if val not in ("no", "prohibit-password", "yes"):
            result.update(refused=True, error="PermitRootLogin 只接受 no / prohibit-password / yes")
            return result
        if val == "no" and not (status.get("sudo_users") or []) and not force:
            result.update(refused=True, error=(
                "没有可 sudo 的非 root 用户，PermitRootLogin no 可能让你无法管理机器。"
                "先建好 sudo 用户，或确认风险后加 --force"))
            return result
        settings["permitrootlogin"] = val
        result["plan"].append(f"PermitRootLogin {val}")
    if pubkey_auth is not None:
        settings["pubkeyauthentication"] = _yesno(bool(pubkey_auth))
        result["plan"].append("PubkeyAuthentication " + settings["pubkeyauthentication"])
    if permit_empty_passwords is not None:
        settings["permitemptypasswords"] = _yesno(bool(permit_empty_passwords))
        result["plan"].append("PermitEmptyPasswords " + settings["permitemptypasswords"])
    if max_auth_tries is not None:
        try:
            tries = int(max_auth_tries)
        except (TypeError, ValueError):
            result.update(refused=True, error="MaxAuthTries 必须是整数")
            return result
        if not 1 <= tries <= 10:
            result.update(refused=True, error="MaxAuthTries 有效范围 1..10，建议 3")
            return result
        settings["maxauthtries"] = str(tries)
        result["plan"].append(f"MaxAuthTries {tries}")
    if x11_forwarding is not None:
        settings["x11forwarding"] = _yesno(bool(x11_forwarding))
        result["plan"].append("X11Forwarding " + settings["x11forwarding"])
    if login_grace_time is not None:
        try:
            grace = int(login_grace_time)
        except (TypeError, ValueError):
            result.update(refused=True, error="LoginGraceTime 必须是整数")
            return result
        if not 10 <= grace <= 300:
            result.update(refused=True, error="LoginGraceTime 有效范围 10..300，建议 30")
            return result
        settings["logingracetime"] = str(grace)
        result["plan"].append(f"LoginGraceTime {grace}")
    if not settings:
        result.update(refused=True, error="没有要改的 SSH 项")
        return result
    port_changed = "port" in settings and int(settings["port"]) != int(current_port)
    if open_firewall is None:
        open_firewall = bool(port_changed)
    sock = status.get("socket") or {}
    if port_changed:
        result["plan"].append("改端口前先放行新端口（不立刻删旧规则）")
        if sock.get("active") or sock.get("enabled"):
            result["plan"].append("检测到 ssh.socket，将写入 ListenStream 覆盖")
    result["plan"].append("写入前备份，sshd -t 失败会自动回滚")
    result["settings"] = settings
    if not apply:
        result["hint"] = "dry-run，未执行。确认后：sudo tmd ssh harden ... --apply"
        return result
    if live and os.geteuid() != 0:
        result.update(refused=True, error="需要 root：sudo tmd ssh harden --apply")
        return result
    drop = Path(socket_dropin or SSH_SOCKET_DROPIN)
    stamp, bundle, _meta = _ssh_make_backup(cfg, backup_dir, socket_dropin=drop)
    result["backup_id"] = stamp
    try:
        changed = apply_sshd_settings(cfg, settings)
        result["results"].append({"step": "写 sshd 配置", "code": 0,
                                  "output": "、".join(changed)})
        if port_changed and (sock.get("active") or sock.get("enabled") or not live):
            drop.parent.mkdir(parents=True, exist_ok=True)
            text = (MANAGED_MARKER + " ssh.socket port\n[Socket]\nListenStream=\n"
                    f"ListenStream={settings['port']}\n")
            _atomic_write(drop, text, mode=0o644)
            result["results"].append({"step": f"写 {drop}", "code": 0,
                                      "output": f"ListenStream={settings['port']}"})
        if live and port_changed and open_firewall:
            result["results"].extend(_ssh_open_firewall(int(settings["port"])))
        ok, detail = _ssh_validate_and_reload(cfg, live, status.get("service"), sock)
        result["results"].append({"step": "sshd -t / reload", "code": 0 if ok else 1,
                                  "output": detail})
        if not ok:
            _ssh_restore_bundle(bundle, cfg, drop)
            if live:
                _ssh_validate_and_reload(cfg, live, status.get("service"), sock)
            result["error"] = "SSH 校验或重载失败，已自动回滚：" + detail
            result["rolled_back"] = True
            return result
        result["applied"] = True
        result["status"] = ssh_status(user=target, config_path=str(cfg),
                                      backup_dir=backup_dir, home=home)
    except Exception as e:  # noqa: BLE001
        try:
            _ssh_restore_bundle(bundle, cfg, drop)
            result["rolled_back"] = True
        except Exception:  # noqa: BLE001
            pass
        result["error"] = f"SSH 加固失败，已尝试回滚：{e}"
    return result


def ssh_restore(backup_id=None, apply=False, backup_dir=None, config_path=None,
                socket_dropin=None):
    backups = _ssh_list_backups(backup_dir)
    result = {"applied": False, "plan": [], "results": [], "error": None,
              "refused": False, "backups": backups, "reminder": _SSH_CLOUD_REMINDER}
    if not backups:
        result.update(refused=True, error="没有可还原的 SSH 备份")
        return result
    chosen = None
    if backup_id:
        chosen = next((b for b in backups if b["id"] == str(backup_id)), None)
        if not chosen:
            result.update(refused=True, error=f"找不到备份 {backup_id}")
            return result
    else:
        chosen = backups[0]
    result["backup_id"] = chosen["id"]
    result["plan"] = [f"还原 SSH 备份 {chosen['id']}", "sshd -t 通过后再 reload"]
    if not apply:
        result["hint"] = "dry-run，未执行。确认后加 --apply"
        return result
    live = _ssh_live(config_path)
    if live and os.geteuid() != 0:
        result.update(refused=True, error="需要 root：sudo tmd ssh restore --apply")
        return result
    bundle = Path(chosen["path"])
    if not (bundle / "meta.json").is_file():
        result.update(refused=True, error=f"备份 {chosen['id']} 缺少 meta.json，拒绝还原")
        return result
    restored, _meta = _ssh_restore_bundle(bundle, config_path, socket_dropin)
    result["results"].append({"step": "还原文件", "code": 0,
                              "output": "、".join(restored) or "无文件"})
    sock = _ssh_socket_info() if live else {}
    ok, detail = _ssh_validate_and_reload(config_path or SSH_CONFIG_PATH, live,
                                          _ssh_service_unit() if live else "ssh", sock)
    result["results"].append({"step": "sshd -t / reload", "code": 0 if ok else 1,
                              "output": detail})
    if not ok:
        result["error"] = detail
        return result
    result["applied"] = True
    return result


def _fail2ban_status():
    installed = which("fail2ban-client")
    active = False
    sshd_jail = False
    detail = "未安装，公网 SSH 建议装"
    if installed:
        detail = "已安装"
        if which("systemctl"):
            active = run(["systemctl", "is-active", "fail2ban"])[1] == "active"
        code, out, _ = run(["fail2ban-client", "status", "sshd"])
        sshd_jail = code == 0 and "sshd" in (out or "").lower() or (
            code == 0 and "Status for the jail" in (out or ""))
        if not sshd_jail:
            code, out, _ = run(["fail2ban-client", "status"])
            sshd_jail = "sshd" in (out or "")
        if active and sshd_jail:
            detail = "已运行，sshd 监狱已启用"
        elif active:
            detail = "fail2ban 在运行，但 sshd 监狱未确认启用"
        else:
            detail = "已安装但未运行"
    return {"installed": installed, "active": active, "sshd_jail": sshd_jail,
            "detail": detail,
            "ok": bool(installed and active and sshd_jail)}


def security_status():
    fail2ban = _fail2ban_status()
    auto = auto_update_status()
    sysctl = []
    all_ok = True
    for key, want in SECURITY_NET_SYSCTL.items():
        cur = _read_sysctl(key)
        ok = cur == want
        if not ok:
            all_ok = False
        sysctl.append({"key": key, "current": cur, "recommended": want, "ok": ok})
    managed = SECURITY_SYSCTL_FILE.exists() and not SECURITY_SYSCTL_FILE.is_symlink()
    return {
        "fail2ban": fail2ban,
        "auto_updates": auto,
        "network": {"items": sysctl, "ok": all_ok, "managed": managed,
                    "file": str(SECURITY_SYSCTL_FILE)},
    }


def security_harden_network(apply=False, restore=False, sysctl_file=None,
                            state_file=None):
    target = Path(sysctl_file or SECURITY_SYSCTL_FILE)
    state_path = Path(state_file or SECURITY_SYSCTL_STATE)
    result = {"applied": False, "plan": [], "results": [], "error": None,
              "refused": False, "restore": bool(restore),
              "status": security_status() if sysctl_file is None else None}
    if restore:
        result["plan"] = [f"删除 {target}（仅限 tuxmend 管理）",
                          "按记录还原这 7 个内核网络 sysctl"]
        if not apply:
            result["hint"] = "dry-run，未执行。确认后加 --apply"
            return result
        if os.geteuid() != 0 and str(target) == str(SECURITY_SYSCTL_FILE):
            result.update(refused=True, error="需要 root")
            return result
        originals = {}
        if state_path.is_file():
            try:
                originals = json.loads(state_path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                originals = {}
        if target.exists() and not target.is_symlink():
            try:
                ours = MANAGED_MARKER in target.read_text(errors="ignore")
            except OSError:
                ours = False
            if not ours:
                result.update(refused=True, error=f"{target} 不是 tuxmend 管理的，拒绝删除")
                return result
            target.unlink()
        sysctl = _sysctl_bin()
        pending = [(key, value) for key, value in (originals.get("originals") or {}).items()
                   if key in SECURITY_NET_SYSCTL and value is not None]
        if pending and not sysctl:
            result.update(applied=False, error="找不到 sysctl（已查 PATH、/usr/sbin、/sbin）")
            return result
        for key, value in pending:
            code, out, err = run([sysctl, "-w", f"{key}={value}"])
            result["results"].append({"step": f"还原 {key}", "code": code,
                                      "output": (out or err)[-200:]})
        result["applied"] = True
        return result
    result["plan"] = [f"写入 {target}"] + [
        f"{k}={v}" for k, v in SECURITY_NET_SYSCTL.items()] + [f"sysctl -p {target}"]
    if not apply:
        result["hint"] = "dry-run，未执行。确认后：sudo tmd security net --apply"
        return result
    if os.geteuid() != 0 and str(target) == str(SECURITY_SYSCTL_FILE):
        result.update(refused=True, error="需要 root：sudo tmd security net --apply")
        return result
    if target.is_symlink():
        result.update(refused=True, error=f"{target} 是符号链接，拒绝写入")
        return result
    if target.exists() and MANAGED_MARKER not in target.read_text(errors="ignore"):
        result.update(refused=True, error=f"{target} 已存在且不是 tuxmend 管理的")
        return result
    saved = {}
    if state_path.is_file():
        try:
            saved = json.loads(state_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            saved = {}
    originals = dict(saved.get("originals") or {})
    for key in SECURITY_NET_SYSCTL:
        originals.setdefault(key, _read_sysctl(key))
    try:
        state_path.parent.mkdir(parents=True, exist_ok=True)
        _atomic_write(state_path, json.dumps({"originals": originals}, indent=2),
                      mode=0o600)
        lines = [MANAGED_MARKER + " kernel network security"]
        lines += [f"{k} = {v}" for k, v in SECURITY_NET_SYSCTL.items()]
        target.parent.mkdir(parents=True, exist_ok=True)
        _atomic_write(target, "\n".join(lines) + "\n", mode=0o644)
        sysctl = _sysctl_bin()
        if not sysctl:
            result.update(applied=False, error="找不到 sysctl（已查 PATH、/usr/sbin、/sbin）")
            return result
        code, out, err = run([sysctl, "-p", str(target)], timeout=30)
        result["results"].append({"step": f"sysctl -p {target}", "code": code,
                                  "output": (out or err)[-200:]})
        if code != 0:
            for key, value in originals.items():
                if key in SECURITY_NET_SYSCTL and value is not None:
                    run([sysctl, "-w", f"{key}={value}"])
            result["error"] = "sysctl -p 失败，已尝试还原运行时值"
            return result
        result["applied"] = True
    except OSError as e:
        result["error"] = str(e)
    return result


def security_enable_fail2ban(apply=False, jail_file=None):
    target = Path(jail_file or FAIL2BAN_JAIL_FILE)
    ports = _ssh_listen_ports() or {22}
    port_s = ",".join(str(p) for p in sorted(ports))
    result = {"applied": False, "plan": [], "results": [], "error": None,
              "refused": False, "status": _fail2ban_status()}
    if not SSH_CONFIG_PATH.exists() and not which("sshd"):
        result["plan"].append("未安装 OpenSSH 服务，暂不配置 sshd 监狱")
        result["hint"] = "先安装 openssh-server，再启用 fail2ban sshd 防护"
        if not apply:
            return result
    pm = pkg_manager()
    if not which("fail2ban-client"):
        if pm == "apt-get":
            result["plan"].append("apt-get install -y fail2ban")
        elif pm in ("dnf", "yum"):
            result["plan"].append(f"{pm} install -y fail2ban")
        else:
            result["plan"].append("请先安装 fail2ban")
    result["plan"] += [f"写入 {target}，监听 SSH 端口 {port_s}",
                       "systemctl enable --now fail2ban"]
    if not apply:
        result["hint"] = "dry-run，未执行。确认后加 --apply"
        return result
    if os.geteuid() != 0 and str(target) == str(FAIL2BAN_JAIL_FILE):
        result.update(refused=True, error="需要 root")
        return result
    if not which("fail2ban-client"):
        error = _package_write_error()
        if error:
            result.update(refused=True, error=error)
            return result
        if pm == "apt-get":
            code, out, err = run(["apt-get", "install", "-y", "fail2ban"], timeout=300)
        elif pm in ("dnf", "yum"):
            code, out, err = run([pm, "install", "-y", "fail2ban"], timeout=300)
        else:
            result.update(refused=True, error="当前系统请手动安装 fail2ban")
            return result
        result["results"].append({"step": "安装 fail2ban", "code": code,
                                  "output": (out or err)[-200:]})
        if code != 0:
            result["error"] = "安装 fail2ban 失败"
            return result
    if target.is_symlink():
        result.update(refused=True, error=f"{target} 是符号链接，拒绝写入")
        return result
    text = (f"{MANAGED_MARKER} fail2ban sshd\n[sshd]\nenabled = true\n"
            f"port = {port_s}\nmaxretry = 5\nfindtime = 10m\nbantime = 1h\n")
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        _atomic_write(target, text, mode=0o644)
    except OSError as e:
        result["error"] = str(e)
        return result
    if which("systemctl"):
        for cmd in (["systemctl", "enable", "--now", "fail2ban"],
                    ["systemctl", "restart", "fail2ban"]):
            code, out, err = run(cmd, timeout=60)
            result["results"].append({"step": " ".join(cmd), "code": code,
                                      "output": (out or err)[-200:]})
    result["applied"] = True
    result["status"] = _fail2ban_status()
    return result


def security_enable_auto_updates(apply=False):
    pm = pkg_manager()
    result = {"applied": False, "plan": [], "results": [], "error": None,
              "refused": False, "status": auto_update_status()}
    if pm in ("dnf", "yum") and not which("dnf-automatic") and not Path(
            "/usr/lib/systemd/system/dnf-automatic.timer").exists():
        result["plan"].append(f"{pm} install -y dnf-automatic")
    inner = do_auto_update(True, apply=False)
    result["plan"].extend(inner.get("plan") or [])
    if inner.get("refused"):
        result.update(refused=True, error=inner.get("error"))
        return result
    if not apply:
        result["hint"] = "dry-run，未执行。确认后加 --apply"
        return result
    if os.geteuid() != 0:
        result.update(refused=True, error="需要 root")
        return result
    error = _package_write_error()
    if error:
        result.update(refused=True, error=error)
        return result
    if pm in ("dnf", "yum"):
        timer_unit = Path("/usr/lib/systemd/system/dnf-automatic.timer")
        if not timer_unit.exists():
            code, out, err = run([pm, "install", "-y", "dnf-automatic"], timeout=300)
            result["results"].append({"step": "安装 dnf-automatic", "code": code,
                                      "output": (out or err)[-200:]})
    done = do_auto_update(True, apply=True)
    result["results"].extend(done.get("results") or [])
    result["applied"] = bool(done.get("applied")) and not done.get("error")
    result["error"] = done.get("error")
    result["status"] = auto_update_status()
    return result


def forward_status(sysctl_file=None):
    ipv4 = _read_sysctl("net.ipv4.ip_forward")
    ipv6 = _read_sysctl("net.ipv6.conf.all.forwarding")
    target = Path(sysctl_file or FORWARD_SYSCTL_FILE)
    managed = target.exists() and not target.is_symlink()
    return {
        "ipv4": ipv4, "ipv6": ipv6,
        "ipv4_on": ipv4 == "1", "ipv6_on": ipv6 == "1",
        "managed": managed, "file": str(target),
        "note": "默认不开启。Docker / WireGuard / Tailscale / 中转节点才需要。",
    }


def _parse_on_off(value):
    if value is None or value == "":
        return None
    raw = str(value).strip().lower()
    if raw in ("on", "yes", "true", "1"):
        return True
    if raw in ("off", "no", "false", "0"):
        return False
    raise ValueError("只接受 on 或 off")


def do_forward(ipv4=None, ipv6=None, apply=False, sysctl_file=None):
    try:
        ipv4_flag = _parse_on_off(ipv4) if not isinstance(ipv4, bool) else ipv4
        ipv6_flag = _parse_on_off(ipv6) if not isinstance(ipv6, bool) else ipv6
    except ValueError as e:
        return {"applied": False, "error": str(e), "refused": True, "plan": []}
    target = Path(sysctl_file or FORWARD_SYSCTL_FILE)
    status = forward_status(target)
    result = {"applied": False, "plan": [], "results": [], "error": None,
              "refused": False, "status": status}
    desired = {}
    if ipv4_flag is not None:
        desired["net.ipv4.ip_forward"] = "1" if ipv4_flag else "0"
    if ipv6_flag is not None:
        desired["net.ipv6.conf.all.forwarding"] = "1" if ipv6_flag else "0"
    if not desired:
        result["plan"] = ["查看当前转发状态"]
        result["hint"] = "未指定 --ipv4/--ipv6，只显示状态"
        return result
    result["plan"] = [f"{k}={v}" for k, v in desired.items()] + [f"写入 {target}", "sysctl -w"]
    result["plan"].append("不会在普通 optimize 里自动打开转发")
    if not apply:
        result["hint"] = "dry-run，未执行。确认后加 --apply"
        return result
    if os.geteuid() != 0 and str(target) == str(FORWARD_SYSCTL_FILE):
        result.update(refused=True, error="需要 root：sudo tmd forward --apply")
        return result
    if target.is_symlink():
        result.update(refused=True, error=f"{target} 是符号链接，拒绝写入")
        return result
    if target.exists() and MANAGED_MARKER not in target.read_text(errors="ignore"):
        result.update(refused=True, error=f"{target} 已存在且不是 tuxmend 管理的")
        return result
    state_path = FORWARD_SYSCTL_STATE
    saved = {}
    if state_path.is_file():
        try:
            saved = json.loads(state_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            saved = {}
    originals = dict(saved.get("originals") or {})
    for key in ("net.ipv4.ip_forward", "net.ipv6.conf.all.forwarding"):
        originals.setdefault(key, _read_sysctl(key))
    try:
        state_path.parent.mkdir(parents=True, exist_ok=True)
        _atomic_write(state_path, json.dumps({"originals": originals}, indent=2),
                      mode=0o600)
    except OSError:
        pass
    current = {}
    if target.exists():
        for line in target.read_text(errors="ignore").splitlines():
            m = re.match(r"\s*([\w.]+)\s*=\s*(\S+)", line)
            if m:
                current[m.group(1)] = m.group(2)
    merged = {**current, **desired}
    lines = [MANAGED_MARKER + " ip forwarding；默认不自动开启"]
    lines += [f"{k} = {v}" for k, v in sorted(merged.items())]
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        _atomic_write(target, "\n".join(lines) + "\n", mode=0o644)
        for key, value in desired.items():
            code, out, err = run(["sysctl", "-w", f"{key}={value}"])
            result["results"].append({"step": f"{key}={value}", "code": code,
                                      "output": (out or err)[-200:]})
            if code != 0:
                result["error"] = f"设置 {key} 失败"
                return result
        result["applied"] = True
        result["status"] = forward_status(target)
    except OSError as e:
        result["error"] = str(e)
    return result


def _bbr_module_loadable():
    if not which("modprobe"):
        return False
    code, _, _ = run(["modprobe", "-n", "tcp_bbr"], timeout=10)
    return code == 0


def parse_swap_size(spec):
    raw = str(spec or "").strip().upper().replace(" ", "")
    m = re.fullmatch(r"(\d+)([MG])", raw)
    if not m:
        raise ValueError("Swap 大小格式如 512M / 1G / 2G / 4G / 8G")
    n, unit = int(m.group(1)), m.group(2)
    if n <= 0:
        raise ValueError("Swap 大小必须大于 0")
    mb = n if unit == "M" else n * 1024
    if mb < 256 or mb > 64 * 1024:
        raise ValueError("Swap 大小需在 256M～64G 之间")
    label = f"{n}{unit}"
    return mb, label


def swap_status(swap_path=None, fstab=None, state_dir=None):
    info = _tuxmend_swap_info(swap_path, fstab, state_dir)
    blockers = _swap_blockers()
    total = used = free = None
    try:
        text = Path("/proc/swaps").read_text()
        rows = [ln.split() for ln in text.splitlines()[1:] if ln.strip()]
        total = sum(int(r[2]) * 1024 for r in rows if len(r) >= 4 and r[2].isdigit())
        used = sum(int(r[3]) * 1024 for r in rows if len(r) >= 4 and r[3].isdigit())
        free = (total - used) if total is not None and used is not None else None
    except OSError:
        pass
    mem = mem_info()
    return {
        "path": info["path"], "ours": info["ours"], "exists": info["exists"],
        "marked": info["marked"], "blockers": blockers,
        "total": total, "used": used, "free": free,
        "memory_total": mem.get("total"),
        "sizes": ["512M", "1G", "2G", "4G", "8G"],
        "note": "小内存机器会自动建议；任意内存都可手动创建 tuxmend Swap。",
    }


def _swap_space_error(path, mb):
    free = _disk_free(str(path.parent)).get("free")
    if free is None or free < mb * 1024 ** 2 + MIN_FREE_BYTES:
        return f"{path.parent} 剩余空间不足或未知，创建 {mb}M Swap 后需至少保留 1G"
    return None


def _swap_line(line, path):
    fields, sep, comment = line.partition("#")
    parts = fields.split()
    return (parts[:3] == [str(path), "none", "swap"]
            and sep + " " + comment.strip() == SWAP_MARKER)


def _swap_identity(path, record):
    st = path.lstat()
    return (stat.S_ISREG(st.st_mode) and
            ("inode" not in record or (st.st_dev, st.st_ino) == (record.get("device"), record["inode"])))


def _create_swapfile(path, fstab, mb, label, state, state_dir):
    """用独占创建的描述符写 dd。保持描述符打开到清理结束，避免 inode 被重用。"""
    if fstab.is_symlink():
        raise OSError(f"{fstab} 是符号链接，拒绝改 fstab")
    existed = fstab.exists()
    old = fstab.read_bytes().decode("utf-8") if existed else ""
    if any(_swap_line(line, path) for line in old.splitlines()):
        raise OSError(f"fstab 已有 {path} 的托管行，拒绝重复创建")
    if existed:
        backup_file(str(fstab))
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    active = persisted = False
    try:
        st = os.fstat(fd)
        record = {"path": str(path), "created_by_tuxmend": True, "size": label,
                  "device": st.st_dev, "inode": st.st_ino}
        try:
            os.fchmod(fd, 0o600)
            code, out, err = run(["dd", "if=/dev/zero", "bs=1M", f"count={mb}", "status=none"],
                                 timeout=300, stdout=fd)
            if code:
                raise OSError(f"dd 创建 swapfile 失败：{(err or out)[-200:]}")
            for cmd in ("mkswap", "swapon"):
                if not _swap_identity(path, record):
                    raise OSError(f"{path} 已被替换，拒绝继续")
                code, out, err = run([cmd, str(path)], timeout=30)
                if code:
                    raise OSError(f"{cmd} 失败：{(err or out)[-200:]}")
            active = True
            line = f"{path} none swap sw 0 0 {SWAP_MARKER}\n"
            _atomic_write(fstab, old + ("\n" if old and not old.endswith("\n") else "") + line)
            persisted = True
            _state_save(dict(state, swapfile=record), state_dir)
            state["swapfile"] = record
        except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
            if not _swap_identity(path, record):
                raise OSError(f"{exc}；{path} 已被替换，未清理") from exc
            if active:
                code, out, err = run(["swapoff", str(path)], timeout=30)
                if code:
                    # 停不下来时保留活动文件，哪怕 fstab 未能写入也尽量留下恢复记录。
                    record["pending"] = not persisted
                    message = f"{exc}；swapoff 失败，保留活动文件 {path}：{(err or out)[-200:]}"
                    try:
                        _state_save(dict(state, swapfile=record), state_dir)
                    except OSError as failed:
                        message += f"；恢复记录保存失败：{failed}"
                    raise OSError(message) from exc
            if persisted:
                if existed:
                    _atomic_write(fstab, old)
                else:
                    fstab.unlink()
            if _swap_identity(path, record):
                path.unlink()
            raise OSError(str(exc)) from exc
    finally:
        os.close(fd)
    return {"step": f"创建 {path}", "code": 0, "output": f"{label} 0600 {SWAP_MARKER}"}


def do_swap(action="status", size=None, apply=False, swap_path=None, fstab=None,
            state_dir=None):
    action = str(action or "status").strip().lower()
    status = swap_status(swap_path, fstab, state_dir)
    result = {"applied": False, "action": action, "plan": [], "results": [],
              "error": None, "refused": False, "status": status}
    if action in ("status", "show", ""):
        return result
    blockers = status.get("blockers") or []
    if blockers:
        result.update(refused=True, error="；".join(blockers))
        return result
    spath = Path(swap_path or SWAP_FILE)
    fstab_path = Path(fstab or "/etc/fstab")
    if action == "remove":
        if not status.get("ours"):
            result.update(refused=True, error="没有 tuxmend 管理的 swapfile，拒绝删除其他 Swap")
            return result
        try:
            state = _state_load(state_dir)
        except ValueError as e:
            result["error"] = str(e)
            return result
        plan = _restore_tuxmend_swap(state, swap_path, fstab, apply=False)
        if plan["error"] or not plan["plan"]:
            result.update(refused=True, error=plan["error"] or "无法确认原 Swap 归属")
            return result
        result["plan"] = plan["plan"]
        if not apply:
            result["hint"] = "dry-run，未执行。确认后加 --apply"
            return result
        if os.geteuid() != 0:
            result.update(refused=True, error="需要 root：sudo tmd swap remove --apply")
            return result
        done = _restore_tuxmend_swap(state, swap_path, fstab, apply=True)
        if not done["error"]:
            try:
                _state_save(state, state_dir)
            except OSError as e:
                done["error"] = f"保存状态失败：{e}"
        result["results"] = done.get("results") or []
        result["error"] = done.get("error")
        result["applied"] = not result["error"]
        result["status"] = swap_status(swap_path, fstab, state_dir)
        return result
    if action not in ("create", "resize"):
        result.update(refused=True, error="swap 动作只接受 status / create / remove")
        return result
    try:
        mb, label = parse_swap_size(size or "2G")
    except ValueError as e:
        result.update(refused=True, error=str(e))
        return result
    error = _swap_space_error(spath, mb)
    if error:
        result.update(refused=True, error=error)
        return result
    if status.get("exists") and not status.get("ours"):
        result.update(refused=True, error=f"{spath} 已存在且不是 tuxmend 创建的，拒绝覆盖")
        return result
    result["plan"] = [f"创建 {label} swapfile {spath}（0600）",
                      "swapon", "写入 fstab 标记行并保存状态"]
    if status.get("ours"):
        result["plan"].insert(0, "先移除现有 tuxmend Swap 再按新大小重建")
    if not apply:
        result["hint"] = "dry-run，未执行。确认后加 --apply"
        return result
    if os.geteuid() != 0:
        result.update(refused=True, error="需要 root：sudo tmd swap create --apply")
        return result
    if fstab_path.is_symlink():
        result.update(refused=True, error=f"{fstab_path} 是符号链接，拒绝改 fstab")
        return result
    try:
        state = _state_load(state_dir)
        if status.get("ours"):
            done = _restore_tuxmend_swap(state, swap_path, fstab, apply=True)
            result["results"].extend(done["results"])
            if done["error"] or not done["plan"]:
                result["error"] = done["error"] or "无法确认原 Swap 归属，已中止重建"
                return result
            _state_save(state, state_dir)
        result["results"].append(_create_swapfile(spath, fstab_path, mb, label, state, state_dir))
    except (OSError, ValueError) as e:
        result["error"] = f"创建 swap 失败：{e}"
        return result
    result["applied"] = True
    result["status"] = swap_status(swap_path, fstab, state_dir)
    return result


def print_ssh_status(r):
    if r.get("error") and not r.get("settings") and r.get("installed") is not False:
        print(r["error"])
        return
    if r.get("installed") is False:
        print(r.get("detail") or "未安装 OpenSSH 服务")
        return
    print(f"SSH 用户 {r.get('user')}  服务 {r.get('service')}  端口 {', '.join(map(str, r.get('ports') or []))}")
    st = r.get("settings") or {}
    print(f"密码登录 {st.get('passwordauthentication')}  Root {st.get('permitrootlogin')}  "
          f"公钥 {st.get('pubkeyauthentication')}  已配公钥 {r.get('key_count')}")
    sock = r.get("socket") or {}
    if sock.get("unit"):
        print(f"Socket {sock.get('unit')} enabled={sock.get('enabled')} active={sock.get('active')}")
    for key in r.get("keys") or []:
        print(f"  #{key['index']} {key['type']} {key['fingerprint']} {key.get('comment') or ''}")
    for warn in r.get("risk_warnings") or []:
        print("! " + warn)
    if r.get("backups"):
        print("可还原备份：" + ", ".join(b["id"] for b in r["backups"][:8]))


def print_security_status(r):
    f = r.get("fail2ban") or {}
    a = r.get("auto_updates") or {}
    n = r.get("network") or {}
    print("fail2ban：" + (f.get("detail") or ""))
    print("自动安全更新：" + (a.get("detail") or ""))
    print("内核网络防护：" + ("已达标" if n.get("ok") else "未全部达标"))
    for item in n.get("items") or []:
        mark = "✓" if item.get("ok") else "!"
        print(f"  [{mark}] {item['key']} 现={item.get('current')} 建议={item.get('recommended')}")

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
    f2b = _fail2ban_status()
    items.append({"item": "fail2ban",
                  "status": "ok" if f2b.get("ok") else "warn",
                  "detail": f2b.get("detail") or "未安装，公网 SSH 建议装"})
    # 自动安全更新
    auto_st = auto_update_status()
    auto = bool(auto_st.get("enabled"))
    items.append({"item": "自动安全更新", "status": "ok" if auto else "info",
                  "detail": ("已配置" if auto else
                             "未开启。可执行 tuxmend update --auto on，或在 Web 面板打开自动安全更新")})
    net = security_status().get("network") or {}
    if net.get("ok"):
        items.append({"item": "内核网络安全", "status": "ok",
                      "detail": "syncookies / rp_filter / 禁重定向与源路由已达标"})
    else:
        bad = [i["key"] for i in (net.get("items") or []) if not i.get("ok")]
        items.append({"item": "内核网络安全", "status": "warn",
                      "detail": "未达标：" + (", ".join(bad[:6]) or "读不到 sysctl")
                      + "。可执行 sudo tmd security net --apply"})
    # 暴露端口
    try:
        port_rep = ports_report()
        high = port_rep.get("high_risk") or []
        if high:
            detail = "；".join(
                f"{r.get('port')}/{r.get('proto')} {r.get('service') or ''} "
                f"{(r.get('risk') or '').replace('🔴 ', '')}".strip()
                for r in high[:6])
            items.append({"item": "暴露端口", "status": "warn",
                          "detail": detail + "。处理：sudo tuxmend ports 核对后，"
                          "在安全组/防火墙关闭，或改绑 127.0.0.1"})
        elif port_rep.get("listening"):
            items.append({"item": "暴露端口", "status": "ok",
                          "detail": "未发现公网高危监听"})
        else:
            items.append({"item": "暴露端口", "status": "info",
                          "detail": "未取得监听端口列表"})
    except Exception:  # noqa: BLE001
        items.append({"item": "暴露端口", "status": "info",
                      "detail": "端口检查失败，可手动跑 tuxmend ports"})
    # 磁盘
    for d in disk_info():
        if d["used_percent"] is not None and d["used_percent"] >= 85:
            items.append({"item": f"磁盘 {d['mount']}", "status": "warn",
                          "detail": f"已用 {d['used_percent']}%，剩余 {human(d['free'])}"})
    # 失败服务
    if not which("systemctl") or not Path("/run/systemd/system").is_dir():
        items.append({"item": "systemd 失败服务", "status": "info",
                      "detail": "未运行 systemd，跳过失败服务检查"})
    else:
        fs = failed_services()
        items.append({"item": "systemd 失败服务", "status": "warn" if fs else "ok",
                      "detail": ", ".join(fs) if fs else "无"})
    logins = logins_report()
    if logins.get("bruteforce"):
        top = "，".join(f"{x['ip']}×{x['count']}" for x in logins["bruteforce"][:3])
        items.append({"item": "SSH 暴破", "status": "warn",
                      "detail": f"高频失败来源：{top}"})
    elif logins.get("unreadable") or not logins.get("sources"):
        items.append({"item": "SSH 暴破", "status": "info",
                      "detail": logins.get("note") or "无权读取或无登录日志"})
    elif logins.get("failed_total"):
        items.append({"item": "SSH 暴破", "status": "info",
                      "detail": f"近期失败 {logins['failed_total']} 次，未达暴破阈值"})
    else:
        items.append({"item": "SSH 暴破", "status": "ok",
                      "detail": "未发现高频失败来源"})
    if logins.get("new_ips"):
        items.append({"item": "登录来源", "status": "warn",
                      "detail": "新出现的成功登录 IP：" + ", ".join(logins["new_ips"][:8])})
    elif logins.get("success_ips"):
        items.append({"item": "登录来源", "status": "ok",
                      "detail": "近期成功登录 IP：" + ", ".join(logins["success_ips"][:8])})
    # 待更新
    if pkg_manager() == "apt-get" and _apt_lists_uninitialized():
        items.append({"item": "待更新软件包", "status": "info",
                      "detail": "软件源索引为空，尚未更新缓存，请先执行 apt update"})
    else:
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
    return {"score": max(0, score), "score_label": "安全审计分", "items": items}


# ---------- 清理 ----------
def _docker_daemon_ok():
    """本机有 docker 命令且 daemon 能应答才算可用。"""
    if not which("docker"):
        return False
    code, _, _ = run(["docker", "info"], timeout=8)
    return code == 0


def docker_clean_preview():
    """只读列出可安全回收的 Docker 构建缓存和悬空镜像。不碰正在用的容器和卷。"""
    preview = {
        "available": False, "dangling_images": [], "dangling_count": 0,
        "build_cache": None, "note": None,
        "actions": ["docker builder prune -f", "docker image prune -f"],
    }
    if not which("docker"):
        preview["note"] = "未安装 docker，跳过"
        return preview
    if not _docker_daemon_ok():
        preview["note"] = "docker 命令在，但 daemon 不可用，跳过"
        return preview
    preview["available"] = True
    code, out, err = run(
        ["docker", "images", "-f", "dangling=true",
         "--format", "{{.ID}} {{.Size}} {{.Repository}}"], timeout=20)
    if code == 0:
        rows = []
        for line in (out or "").splitlines():
            parts = line.split()
            if parts:
                rows.append({"id": parts[0], "size": parts[1] if len(parts) > 1 else "",
                             "name": parts[2] if len(parts) > 2 else "<none>"})
        preview["dangling_images"] = rows[:50]
        preview["dangling_count"] = len(rows)
    else:
        preview["note"] = (err or out or "读不到悬空镜像")[:200]
    code, out, err = run(["docker", "system", "df"], timeout=20)
    if code == 0:
        preview["build_cache"] = out
    preview["note"] = ("只回收构建缓存和悬空镜像；不删正在使用的容器、镜像和数据卷。"
                       "真正清理需显式确认或加 --docker")
    return preview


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
    docker = docker_clean_preview()
    if docker.get("available"):
        plan.append({
            "path": "docker",
            "label": (f"Docker 悬空镜像 {docker.get('dangling_count') or 0} 个"
                      " + 无用构建缓存（默认不删，需 --docker 或面板单独确认）"),
            "size": 0,
            "docker": True,
        })
    return plan


def do_clean(apply=False, docker=False):
    plan = clean_plan()
    docker_preview = docker_clean_preview()
    total = sum(p["size"] for p in plan)
    actions = []
    pm = pkg_manager()
    if pm == "apt-get":
        actions.append(["apt-get", "clean"])
    elif pm in ("dnf", "yum"):
        actions.append([pm, "clean", "all"])
    if which("journalctl"):
        actions.append(["journalctl", "--vacuum-time=7d"])
    docker_actions = []
    if docker and docker_preview.get("available"):
        docker_actions = [["docker", "builder", "prune", "-f"],
                          ["docker", "image", "prune", "-f"]]
    results = []
    note = ("不自动 autoremove（防误卸）；想卸先 apt-get -s autoremove 看清单。"
            "不自动清理 ~/.cache（里面常有应用数据）。"
            "Docker 默认只预览，不删容器和卷。")
    if apply:
        if os.geteuid() != 0:
            return {"plan": plan, "reclaimable_estimate": total, "note": note,
                    "actions": [" ".join(a) for a in actions + docker_actions],
                    "docker": docker_preview, "docker_requested": bool(docker),
                    "applied": False, "results": [],
                    "error": "需要 root：sudo tuxmend clean --apply"}
        for cmd in actions + docker_actions:
            code, out, err = run(cmd, timeout=300)
            results.append({"cmd": " ".join(cmd), "code": code,
                            "output": (out or err)[-500:]})
    ok = apply and results and all(r["code"] == 0 for r in results)
    if apply and not actions and not docker_actions:
        ok = True
    return {"plan": plan, "reclaimable_estimate": total, "note": note,
            "actions": [" ".join(a) for a in actions + docker_actions],
            "docker": docker_preview, "docker_requested": bool(docker),
            "applied": bool(ok), "results": results,
            "error": None if (not apply or ok) else "部分清理命令失败，看 results"}


# ---------- 初始化 ----------
def init_plan():
    pm = pkg_manager()
    steps = []
    if pm == "apt-get":
        steps.append({"name": "安全更新（走 update 安全门）", "cmd": "tuxmend update --apply"})
        steps.append({"name": "装基础工具", "cmd": "apt-get install -y curl wget vim htop git ufw fail2ban"})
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


def _init_firewall_rules(extra):
    explicit = set()
    for rule in extra or ():
        if not re.fullmatch(r"[1-9][0-9]{0,4}/(tcp|udp)", rule) or int(rule.split("/")[0]) > 65535:
            raise ValueError(f"无效放行规则 {rule!r}，请指定端口/协议，如 443/tcp")
        explicit.add(rule)
    rows, error = _ss_listening()
    if error:
        raise ValueError(error)
    socket_info = _ssh_socket_info()
    socket_ports = set()
    if socket_info.get("active"):
        socket_ports.update(socket_info.get("runtime", socket_info.get("listen")) or [])
        if not socket_ports:
            raise ValueError("SSH socket 监听端口未知")
    ssh = set()
    candidates = set()
    other = set()
    for row in rows:
        if row.get("exposure") == "loopback":
            continue
        port, proto = row["port"], row["proto"]
        if not 1 <= port <= 65535 or proto not in ("tcp", "udp"):
            raise ValueError("无法解析监听端口")
        owners = set(row.get("process", "").split(","))
        if proto == "tcp":
            if owners == {"sshd"} or (port in socket_ports and owners <= {"systemd", "sshd"}):
                ssh.add(port)
                continue
            other.add(port)
        risk = row.get("risk_level") or _port_risk(port, row.get("exposure", "public"))[0]
        candidates.add(f"{port}/{proto}" + (f" ({risk})" if risk else ""))
    # sshd 子进程也可能监听反向转发端口，只自动保留与服务配置吻合的监听。
    if ssh - socket_ports:
        rc, config, _ = run(["sshd", "-T"])
        configured = {int(p) for p in re.findall(r"^port\s+(\d+)$", config, re.M)} if not rc else set()
        for port in ssh - socket_ports - configured:
            candidates.add(f"{port}/tcp (未确认 SSH)")
        ssh.intersection_update(configured | socket_ports)
    connection = os.environ.get("SSH_CONNECTION", "").split()
    if (not ssh or ssh & other or not socket_ports <= ssh
            or (connection and (len(connection) != 4 or connection[3] not in {str(p) for p in ssh}))):
        raise ValueError("无法可靠确认当前 SSH 监听端口，拒绝启用防火墙")
    rules = sorted({f"{p}/tcp" for p in ssh} | explicit)
    return rules, sorted(candidates)


def _fw_run(cmd):
    rc, out, err = run(cmd, timeout=60)
    if rc:
        raise ValueError(f"{' '.join(cmd)} 失败：{(err or out)[-200:]}")
    return out


def _init_ufw(rules, undo):
    def active():
        status = _fw_run(["ufw", "status"])
        if not re.match(r"^Status: (active|inactive)\b", status):
            raise ValueError("无法确认 ufw 状态")
        return status.startswith("Status: active")

    def added():
        output = _fw_run(["ufw", "show", "added"])
        if re.search(r"^ufw (?:deny|reject)\b", output, re.M):
            raise ValueError("ufw 已有拒绝规则，无法保证 SSH 放行优先级")
        return set(re.findall(r"^ufw allow (\d+/(?:tcp|udp))\s*$", output, re.M))

    was_active = active()
    existing = added()
    for rule in rules:
        if rule in existing:
            continue
        out = _fw_run(["ufw", "allow", rule])
        if "Skipping adding existing rule" not in out:
            undo.append(["ufw", "--force", "delete", "allow", rule])
    if not set(rules) <= added():
        raise ValueError("ufw 放行规则校验失败")
    if not was_active:
        undo.append(["ufw", "--force", "disable"])
        _fw_run(["ufw", "--force", "enable"])
        if not active():
            raise ValueError("ufw 启用后状态异常")


def _active_firewalld_zone():
    zones = [line.split()[0] for line in _fw_run(
        ["firewall-cmd", "--get-active-zones"]).splitlines() if line and not line[0].isspace()]
    if len(zones) != 1 or not re.fullmatch(r"[\w.-]+", zones[0]):
        raise ValueError("不能唯一确认 firewalld 活动 zone")
    return zones[0]


def _init_firewalld(rules, undo):
    enabled, active = _timer_state("firewalld")
    if active:
        zone = _active_firewalld_zone()
        permanent = ["firewall-cmd", "--permanent"]
    else:
        # 未运行时 firewall-cmd 无法工作。仅在没有其他接口/来源绑定时使用默认区。
        permanent = ["firewall-offline-cmd"]
        zone = _fw_run(permanent + ["--get-default-zone"])
        zones = _fw_run(permanent + ["--list-all-zones"])
        if (not re.fullmatch(r"[\w.-]+", zone) or not re.search(
                rf"^{re.escape(zone)}(?:\s|$)", zones, re.M)
                or re.search(r"^\s*(?:interfaces|sources):[ \t]*\S", zones, re.M)):
            raise ValueError("离线无法唯一确认 firewalld zone，拒绝启用")
    runtime = ["firewall-cmd", f"--zone={zone}"]
    for prefix in [permanent + [f"--zone={zone}"]] + ([runtime] if active else []):
        existing = _fw_run(prefix + ["--list-ports"]).split()
        for rule in rules:
            if rule not in existing:
                _fw_run(prefix + [f"--add-port={rule}"])
                undo.append(prefix + [f"--remove-port={rule}"])
        if not set(rules) <= set(_fw_run(prefix + ["--list-ports"]).split()):
            raise ValueError(f"firewalld {zone} 放行规则校验失败")
    if not active:
        _fw_run(permanent + ["--check-config"])
    if not enabled or not active:
        if not enabled:
            undo.append(["systemctl", "disable", "firewalld"])
        if not active:
            undo.append(["systemctl", "stop", "firewalld"])
        _fw_run(["systemctl", "enable", "--now", "firewalld"])
    if (_active_firewalld_zone() != zone
            or not set(rules) <= set(_fw_run(runtime + ["--list-ports"]).split())):
        raise ValueError("firewalld 生效 zone 或规则与预期不符")


def _enable_init_firewall(backend, rules):
    undo = []
    try:
        if backend == "UFW_SSH":
            _init_ufw(rules, undo)
        else:
            _init_firewalld(rules, undo)
    except ValueError as exc:
        errors = [str(exc)]
        for command in reversed(undo):
            try:
                _fw_run(command)
            except ValueError as rollback:
                errors.append(f"回滚失败：{rollback}")
        return 1, "；".join(errors)
    return 0, "已校验并启用防火墙，放行 " + ", ".join(rules)


def do_init(apply=False, allow_ports=None):
    steps = init_plan()
    results = []
    if apply:
        if os.geteuid() != 0:
            return {"steps": steps, "applied": False,
                    "error": "需要 root：sudo tuxmend init --apply"}
        if any(s["cmd"].startswith(("apt-get ", "dnf ", "yum ")) for s in steps):
            error = _package_write_error()
            if error:
                return {"steps": steps, "applied": False, "refused": True,
                        "results": [], "error": error}
    firewall = next((s for s in steps if s["cmd"] in ("UFW_SSH", "FIREWALLD_SSH")), None)
    if firewall:
        try:
            rules, candidates = _init_firewall_rules(allow_ports)
        except ValueError as exc:
            firewall["name"] = "拒绝自动启用防火墙"
            return {"steps": steps, "results": [], "applied": False,
                    "refused": True, "error": str(exc)}
        firewall["rules"] = rules
        firewall["candidates"] = candidates
        firewall["name"] = ("监听候选（不自动放行）" + (", ".join(candidates) or "无")
                            + "；防火墙实际放行 " + ", ".join(rules))
    if apply:
        for s in steps:
            cmd = s["cmd"]
            if cmd.startswith("MANUAL:"):
                results.append({"step": s["name"], "code": 0,
                                "output": f"未自动执行，请手动：{cmd[7:]}"})
                continue
            if cmd == "tuxmend update --apply":
                r = do_update(apply=True)
                results.append({"step": s["name"], "code": 0 if r.get("applied") else 1,
                                "output": "；".join(r.get("blockers") or [r.get("error") or "安全更新完成"])})
                if not r.get("applied"):
                    break
                continue
            if cmd in ("UFW_SSH", "FIREWALLD_SSH"):
                try:
                    current, _ = _init_firewall_rules(allow_ports)
                    if current != s["rules"]:
                        raise ValueError("SSH 监听端口发生变化，拒绝启用防火墙")
                    code, output = _enable_init_firewall(cmd, current)
                except ValueError as exc:
                    code, output = 1, str(exc)
                results.append({"step": s["name"], "code": code, "output": output})
                if code:
                    break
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


def _apt_upgradable_rows():
    """解析 apt list --upgradable -> [(name, suite), ...]。只读。"""
    if not which("apt"):
        return None
    rc, out, _ = run(["apt", "list", "--upgradable"], timeout=60)
    if rc:
        return None
    rows = []
    for line in out.splitlines():
        m = re.match(r"^([^/\s]+)/(\S+)\s", line)
        if m:
            rows.append((m.group(1), m.group(2)))
    return rows


def _apt_pending():
    """只读预估。suite 只用于展示，实际安装另查候选版本的 Release 元数据。"""
    if _apt_lists_uninitialized():
        return None, None, [], []
    rows = _apt_upgradable_rows()
    pkgs = [name for name, _ in rows or ()]
    try:
        distro, code = _apt_release()
        suites = {code + "-security"}
        if distro == "Ubuntu":
            suites.update({code + "-infra-security", code + "-apps-security"})
        security = [name for name, source in rows or () if suites.intersection(source.split(","))]
    except ValueError:
        security = None
    checker = "/usr/lib/update-notifier/apt-check"
    if Path(checker).exists():
        rc, out, err = run([checker], timeout=60)
        m = re.fullmatch(r"\s*(\d+);(\d+)\s*", err or out)
        if not rc and m:
            return int(m[1]), int(m[2]), pkgs[:80], security or []
    if rows is None:
        return None, None, [], []
    return len(pkgs), len(security) if security is not None else None, pkgs[:80], security or []


APT_NONINTERACTIVE = ["env", "DEBIAN_FRONTEND=noninteractive"]
APT_CONF_GUARD = ["-o", "Dpkg::Options::=--force-confdef",
                  "-o", "Dpkg::Options::=--force-confold"]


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


def _managed_unit_text(path, *, require_root=False):
    """只接受普通文件首行的完整托管声明。缺失与不可读必须区分。"""
    try:
        st = path.lstat()
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"{path} 不是普通单元文件，拒绝操作")
    if require_root and (st.st_uid != 0 or st.st_mode & 0o022):
        raise ValueError(f"{path} 必须由 root 拥有且组/其他用户不可写")
    text = path.read_bytes().decode("utf-8")
    if text.partition("\n")[0] != MANAGED_MARKER:
        raise ValueError(f"{path} 不是 tuxmend 管理的单元，拒绝操作")
    return text


def _check_unit_directory(directory):
    for parent in (directory, *directory.parents):
        st = parent.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
            raise ValueError(f"{parent} 不是安全的 root 单元目录")


def _timer_state(name):
    enabled = run(["systemctl", "is-enabled", name])
    active = run(["systemctl", "is-active", name])
    if not ((enabled[0] == 0 and enabled[1] == "enabled") or
            (enabled[0] != 0 and enabled[1] == "disabled")):
        raise ValueError(f"无法确认 {name} 是否启用")
    if not ((active[0] == 0 and active[1] == "active") or
            (active[0] == 3 and active[1] in ("inactive", "failed"))):
        raise ValueError(f"无法确认 {name} 是否运行")
    return enabled[0] == 0, active[0] == 0


def _apply_auto_timer(result, target, unit_dir, enable, use_timer):
    timer, service = (unit_dir / n for n in AUTO_UPDATE_UNITS)
    files = {target: (f"{MANAGED_MARKER} auto security updates；tuxmend 不会自动重启\n"
                      'APT::Periodic::Update-Package-Lists "0";\n'
                      'APT::Periodic::Unattended-Upgrade "0";\n')}
    previous = {}
    timer_action = None
    was_enabled = was_active = False
    try:
        if use_timer or (not enable and (timer.exists() or timer.is_symlink())):
            if not _systemd_running():
                raise ValueError("未运行 systemd，无法开关自动更新定时器")
            cmd = " ".join(_self_command()) if use_timer else None
            _check_unit_directory(unit_dir)
            for path in (service, timer):
                old = _managed_unit_text(path, require_root=True)
                if old is not None:
                    previous[path] = (old, stat.S_IMODE(path.lstat().st_mode))
            if timer in previous:
                was_enabled, was_active = _timer_state(timer.name)
            timer_action = "enable" if use_timer else "disable"
            if use_timer:
                files[service] = (
                    f"{MANAGED_MARKER}\n[Unit]\nDescription=tuxmend 定期安全更新\n\n"
                    f"[Service]\nType=oneshot\nExecStart={cmd} update --apply\n")
                files[timer] = (
                    f"{MANAGED_MARKER}\n[Unit]\nDescription=tuxmend 每日安全更新\n\n"
                    "[Timer]\nOnCalendar=daily\nRandomizedDelaySec=1h\nPersistent=true\n\n"
                    "[Install]\nWantedBy=timers.target\n")
        if target.exists():
            previous[target] = (target.read_bytes().decode("utf-8"), stat.S_IMODE(target.stat().st_mode))
            backup_file(str(target))
    except (OSError, ValueError) as e:
        result.update(refused=True, error=f"自动更新预检查或备份失败：{e}")
        return

    def systemctl(*args):
        argv = ["systemctl", *args]
        code, out, err = run(argv, timeout=60)
        result["results"].append({"step": " ".join(argv), "code": code,
                                  "output": (out or err)[-200:]})
        if code:
            raise OSError(f"{' '.join(argv)} 失败：{(err or out)[-200:]}")

    written = []
    attempted = False
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        for path, text in files.items():
            try:
                _atomic_write(path, text)
            except OSError as exc:
                raise OSError(f"写 {path} 失败：{exc}") from exc
            written.append(path)
            result["results"].append({"step": f"写 {path}", "code": 0, "output": "已写入"})
            if use_timer and path == target:
                try:
                    _apt_security_policy(require_periodic_off=True)
                except ValueError as exc:
                    raise OSError(str(exc)) from exc
        if use_timer:
            systemctl("daemon-reload")
        if timer_action:
            attempted = True
            systemctl(timer_action, "--now", timer.name)
    except OSError as e:
        errors = [str(e)]
        # enable --now 可能只完成了一半，先撤销新增的运行/启用状态。
        def recover(fn, *args):
            try:
                fn(*args)
            except OSError as exc:
                errors.append(f"恢复失败：{exc}")

        if attempted and use_timer:
            if not was_active:
                recover(systemctl, "stop", timer.name)
            if not was_enabled:
                recover(systemctl, "disable", timer.name)
        for path in reversed(written):
            if path in previous:
                recover(_atomic_write, path, *previous[path])
            else:
                recover(path.unlink)
        if timer in written:
            recover(systemctl, "daemon-reload")
        if attempted and not use_timer:
            if was_enabled:
                recover(systemctl, "enable", timer.name)
            if was_active:
                recover(systemctl, "start", timer.name)
        result["error"] = "；".join(errors)
        return
    result["applied"] = True


def auto_update_status():
    """检测定期自动安全补丁是否开启。只读。"""
    pm = pkg_manager()
    info = {"pkg_manager": pm, "enabled": False, "backend": None, "detail": ""}
    auto = Path("/etc/apt/apt.conf.d/20auto-upgrades")
    if pm == "apt-get":
        text = ""
        if auto.exists() and not auto.is_symlink():
            try:
                text = auto.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                text = ""
        enabled = bool(re.search(r'APT::Periodic::Unattended-Upgrade\s+"1"', text))
        info.update(backend="unattended-upgrades", enabled=enabled,
                    detail=("已开启定期自动安全补丁" if enabled
                            else "未开启定期自动安全补丁"))
        info["unattended_installed"] = bool(which("unattended-upgrade"))
        if enabled:
            info["detail"] = "系统 unattended-upgrades 已开启，未验证是否仅安装安全补丁"
        else:
            info.update(backend="tuxmend-timer", enabled=False, detail="自动更新定时器未开启")
            if _systemd_running():
                try:
                    if all(_managed_unit_text(UNIT_DIR / n, require_root=True) for n in AUTO_UPDATE_UNITS):
                        if all(_timer_state(AUTO_UPDATE_UNITS[0])):
                            info.update(enabled=True, detail="已用 tuxmend systemd timer 做定期安全补丁")
                except (OSError, ValueError) as e:
                    info["detail"] = str(e)
        return info
    if pm in ("dnf", "yum"):
        timer_on = False
        if _systemd_running():
            timer_on = run(["systemctl", "is-enabled", "dnf-automatic.timer"])[1] == "enabled"
        info.update(backend="dnf-automatic", enabled=timer_on,
                    detail=("dnf-automatic.timer 已开启" if timer_on
                            else "dnf-automatic.timer 未开启"))
        return info
    info["detail"] = "当前包管理器不支持自动安全更新开关"
    return info


def do_auto_update(enable=True, apply=False, conf_path=None, unit_dir=None):
    """开启/关闭定期自动安全补丁。默认 dry-run。"""
    status = auto_update_status()
    result = {"applied": False, "enable": bool(enable), "status": status,
              "plan": [], "results": [], "error": None, "refused": False}
    pm = pkg_manager()
    target = Path(conf_path or "/etc/apt/apt.conf.d/20auto-upgrades")
    unit_dir = Path(unit_dir or UNIT_DIR)
    use_timer = pm == "apt-get" and enable
    if pm == "apt-get":
        if enable:
            result["plan"] = [
                "验证 apt-config 安全源和重启设置",
                f"关闭 {target} 的独立无人值守更新",
                "使用 tuxmend-update.timer 每天执行相同的 update --apply（需 python3-apt）",
            ]
            if not _systemd_running():
                result["unsupported"] = True
        else:
            result["plan"] = [f"关闭 {target} 的 Unattended-Upgrade",
                              "如有 tuxmend-update.timer 则停用"]
    elif pm in ("dnf", "yum"):
        verb = "enable --now" if enable else "disable --now"
        result["plan"] = [f"systemctl {verb} dnf-automatic.timer"]
    else:
        result.update(refused=True, error="当前系统不支持自动安全更新开关")
        return result
    if not apply:
        result["hint"] = ("dry-run，未执行。确认后：sudo tuxmend update --auto "
                          + ("on" if enable else "off") + " --apply")
        if result.get("unsupported"):
            result["hint"] = "当前环境无法开启定期自动安全更新（需要 systemd）"
        elif pm in ("dnf", "yum") and not _systemd_running():
            result["hint"] = "当前环境未运行 systemd，无法开关 dnf-automatic.timer"
            result["unsupported"] = True
        return result
    blockers = []
    if os.geteuid() != 0:
        blockers.append("需要 root：sudo tuxmend update --auto "
                        + ("on" if enable else "off") + " --apply")
    if blockers:
        result.update(refused=True, error="；".join(blockers), blockers=blockers)
        return result
    if pm == "apt-get":
        if target.is_symlink():
            result.update(refused=True, error=f"{target} 是符号链接，拒绝写入")
            return result
        if enable:
            try:
                policy = _apt_security_policy()
                if not _apt_bindings_available():
                    raise ValueError("缺少系统 python3-apt，拒绝启用定时安装")
                result["plan"].append(policy[-1])
            except ValueError as exc:
                result.update(refused=True, error=str(exc))
                return result
        _apply_auto_timer(result, target, unit_dir, enable, use_timer)
        result["status"] = auto_update_status()
        return result
    # dnf / yum
    if not _systemd_running():
        result["error"] = "没跑 systemd，无法开关 dnf-automatic.timer"
        return result
    verb = ["systemctl", "enable", "--now", "dnf-automatic.timer"] if enable else \
        ["systemctl", "disable", "--now", "dnf-automatic.timer"]
    code, out, err = run(verb, timeout=60)
    result["results"].append({"step": " ".join(verb), "code": code,
                              "output": (out or err)[-200:]})
    result["applied"] = code == 0
    if code != 0:
        result["error"] = (out or err or "开关 dnf-automatic 失败")[-200:]
    result["status"] = auto_update_status()
    return result


def update_check(inspect_apt=True):
    """只读检查：待更新/安全更新/需重启/内核/锁/磁盘。返回 dict 供 JSON。"""
    pm = pkg_manager()
    pending = security = None
    pkgs, security_pkgs, note = [], [], ""
    lists_empty = pm == "apt-get" and _apt_lists_uninitialized()
    if pm == "apt-get":
        if inspect_apt:
            pending, security, pkgs, security_pkgs = _apt_pending()
        note = ("软件源索引为空，尚未更新缓存，请先执行 apt update"
                if lists_empty else
                "基于本地软件源索引，可能不是最新（apt-get update 后更准）")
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
        "pending_packages": pkgs,
        "security_packages": security_pkgs,
        "auto_update": auto_update_status(),
        "apt_lists_ready": (not lists_empty) if pm == "apt-get" else None,
    }


def _readonly_system_dirs(paths=("/usr", "/etc", "/var/lib")):
    blocked = []
    for path in paths:
        try:
            if (not os.path.isdir(path) or not os.access(path, os.W_OK)
                    or os.statvfs(path).f_flag & getattr(os, "ST_RDONLY", 1)):
                blocked.append(path)
        except OSError:
            blocked.append(path)
    return blocked


def _package_write_error():
    blocked = _readonly_system_dirs()
    if blocked:
        return f"{', '.join(blocked)} 只读或无法确认可写，拒绝装包，请在可写系统的终端执行"
    return None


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
    elif os.geteuid() == 0:
        error = _package_write_error()
        if error:
            blockers.append(error)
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


def _apt_release():
    osr = read_os_release()
    family = osr.get("ID", "").lower()
    code = osr.get("VERSION_CODENAME", "")
    if family not in ("debian", "ubuntu") or not re.fullmatch(r"[a-z][a-z0-9-]*", code):
        raise ValueError("无法确认 APT 发行版及代号")
    return family.capitalize(), code


def _apt_origin_fields(kind, value, distro, code):
    value = value.replace("${distro_id}", distro).replace("${distro_codename}", code)
    if kind == "allowed-origins":
        parts = value.split(":")
        if len(parts) != 2:
            raise ValueError("无法解析 Allowed-Origins")
        return {"origin": parts[0], "archive": parts[1]}
    fields = {}
    aliases = {"o": "origin", "a": "archive", "suite": "archive",
               "n": "codename", "l": "label"}
    for item in value.split(","):
        key, sep, val = item.strip().partition("=")
        key = aliases.get(key, key)
        if (not sep or key not in ("origin", "archive", "codename", "label")
                or key in fields or not val):
            raise ValueError("无法解析 Origins-Pattern")
        fields[key] = val
    return fields


def _apt_origin_kind(fields, distro, code):
    """只接受当前发行版的确切组合。基础源、普通更新不获得安装授权。"""
    origin = fields.get("origin")
    label = fields.get("label")
    archive = fields.get("archive")
    codename = fields.get("codename")
    if distro == "Ubuntu" and origin in ("UbuntuESM", "UbuntuESMApps"):
        suffix = "infra" if origin == "UbuntuESM" else "apps"
        if (archive == f"{code}-{suffix}-security" and label in (None, origin)
                and codename in (None, code)):
            return "security"
    if origin != distro:
        raise ValueError("APT Origin 与发行版不匹配")
    if distro == "Debian" and label == "Debian-Security":
        if codename in (code, code + "-security") and archive is None:
            return "security"
    if label not in (None, distro):
        raise ValueError("未知 APT Label")
    for suffix, kind in (("-security", "security"), ("", "base"),
                         ("-updates", "updates"), ("-backports", "backports")):
        suite = code + suffix
        if archive == suite and codename in (None, code if distro == "Ubuntu" else suite):
            return kind
        if distro == "Debian" and archive is None and codename == suite:
            return kind
    raise ValueError("未知 APT suite 或 codename")


def _apt_bindings_available():
    return all(importlib.util.find_spec(module) is not None for module in ("apt", "apt_pkg"))


def _apt_config_dump():
    rc, dump, err = run(["apt-config", "dump"])
    if rc or err or not (dump or "").strip():
        raise ValueError("apt-config dump 失败或为空，无法验证安全更新策略")
    for line in dump.splitlines():
        if line.strip() and not re.fullmatch(r'\s*\S+\s+".*";\s*', line):
            raise ValueError("apt-config dump 格式未知")
        if re.match(r"^\s*Unattended-Upgrade::Automatic-Reboot(?:\s|$)", line, re.I):
            if not re.fullmatch(r'\s*Unattended-Upgrade::Automatic-Reboot\s+"(?:false|no|0|off)";\s*',
                                line, re.I):
                raise ValueError("Automatic-Reboot 未明确关闭，拒绝自动重启")
    return dump


def _apt_security_policy(require_periodic_off=False):
    dump = _apt_config_dump()
    if require_periodic_off:
        periodic = [line.strip().lower() for line in dump.splitlines()
                    if line.strip().lower().startswith("apt::periodic::unattended-upgrade")]
        if periodic != ['apt::periodic::unattended-upgrade "0";']:
            raise ValueError("无法确认系统独立无人值守更新已关闭")
    distro, code = _apt_release()
    allowed, skipped = set(), set()
    for line in dump.splitlines():
        line = line.strip()
        prefix = "unattended-upgrade::"
        if not line.lower().startswith(prefix):
            continue
        key = line.split(None, 1)[0][len(prefix):].lower()
        if not key.startswith(("allowed-origin", "origins-pattern")):
            continue
        m = re.fullmatch(r'([^\s]+)\s+"([^"]*)";', line)
        if not m:
            raise ValueError("apt-config 来源或重启配置格式未知")
        value = m[2]
        if key in ("allowed-origins", "origins-pattern") and not value:
            continue  # apt-config dump 的数组父节点
        if key not in ("allowed-origins::", "origins-pattern::") or not value:
            raise ValueError("apt-config 来源格式未知")
        fields = _apt_origin_fields(key[:-2], value, distro, code)
        kind = _apt_origin_kind(fields, distro, code)
        if kind == "security":
            allowed.add(fields["origin"])
        else:
            skipped.add(kind)
    if not allowed:
        raise ValueError("apt-config 未识别到当前发行版的安全源")
    reason = ("配置还含非安全源 " + ", ".join(sorted(skipped)) if skipped
              else "需逐版本验证来源和依赖")
    return distro, code, allowed, reason + "，改用受限 APT 事务"


def _security_index(index, distro, code, allowed):
    """按 Release 元数据匹配，Debian 的 Archive 常为 stable-security。"""
    if index.origin not in allowed:
        return False
    if distro == "Debian":
        return (index.origin == "Debian" and index.label == "Debian-Security"
                and index.codename == code + "-security")
    suffix = {"Ubuntu": "", "UbuntuESM": "-infra", "UbuntuESMApps": "-apps"}
    return (index.label == index.origin and index.codename == code
            and index.archive == code + suffix[index.origin] + "-security")


def _apt_security_transaction(cache, policy, hold_state):
    distro, code, allowed, _ = policy

    def security(index):
        return _security_index(index, distro, code, allowed)

    def verified(version):
        # 同版本出现在不同源时不能指定下载顺序，必须全部符合。
        origins = version.origins
        if not origins:
            raise ValueError(f"{version.version} 来源未知")
        if not any(map(security, origins)):
            if any(o.archive == code + "-security" or o.label == "Debian-Security" for o in origins):
                raise ValueError(f"{version.version} 声明的安全源与发行版或策略不符")
            return False
        if not all(o.trusted and security(o) for o in origins):
            raise ValueError(f"{version.version} 存在混合或不可信来源")
        return True

    indexes = [i for i in cache._cache.file_list
               if i.index_type == "Debian Package Index" and security(i)]
    if not indexes or not all(cache._list.find_index(i).is_trusted for i in indexes):
        raise ValueError("刷新后安全源软件包索引仍为空或来源不匹配")
    if cache.broken_count or cache.get_changes():
        raise ValueError("APT 存在未完成的依赖或包变更")
    selected = {}
    for pkg in cache:
        if not pkg.is_upgradable:
            continue
        candidate = pkg.candidate
        if candidate is None:
            raise ValueError(f"{pkg.name} 候选版本未知")
        if verified(candidate):
            if pkg._pkg.selected_state == hold_state:
                raise ValueError(f"{pkg.fullname} 被标记为保留，拒绝绕过")
            selected[pkg.fullname] = candidate.version
    for name in selected:
        cache[name].mark_install(auto_fix=False, auto_inst=False, from_user=False)
    changes = cache.get_changes()
    if cache.broken_count or {p.fullname for p in changes} != set(selected):
        raise ValueError("依赖不满足或包含额外变更，拒绝安装")
    for pkg in changes:
        candidate = pkg.candidate
        if (not pkg.marked_upgrade or not candidate
                or candidate.version != selected[pkg.fullname] or not verified(candidate)):
            raise ValueError(f"{pkg.fullname} 候选版本或来源发生变化")
    if selected and not cache.commit(allow_unauthenticated=False):
        raise RuntimeError("APT 提交失败")
    return selected


def _apt_install_security(policy):
    # 使用同一份锁内缓存提交，避免模拟后再执行 apt-get 时重新解依赖。
    import apt
    import apt_pkg
    old = os.environ.get("DEBIAN_FRONTEND")
    try:
        os.environ["DEBIAN_FRONTEND"] = "noninteractive"
        for option in ("--force-confdef", "--force-confold"):
            apt_pkg.config.set("Dpkg::Options::", option)
        with apt_pkg.SystemLock():
            with apt.Cache() as cache:
                return _apt_security_transaction(cache, policy, apt_pkg.SELSTATE_HOLD)
    finally:
        if old is None:
            os.environ.pop("DEBIAN_FRONTEND", None)
        else:
            os.environ["DEBIAN_FRONTEND"] = old


def do_update(apply=False, upgrade_all=False):
    """默认只读检查；apply=True 且前置检查全过才装更新。
    默认只装安全补丁；upgrade_all=True（CLI --all）才做全部系统更新。
    apt：仅安全模式刷新后用 python3-apt 校验并提交同一事务。
    dnf/yum：默认 upgrade --security；--all 才全量 upgrade。
    pacman：永远拒绝。永不自动重启。"""
    check = update_check(inspect_apt=False) if apply else update_check()
    result = {"check": check, "applied": False, "refused": False,
              "blockers": [], "results": [], "reboot_after": None,
              "upgrade_all": bool(upgrade_all),
              "mode": "all" if upgrade_all else "security"}
    if not apply:
        if check["pkg_manager"] == "pacman":
            result["hint"] = "pacman 请手动：pacman -Syu（不要只跑 pacman -Sy）"
        elif check.get("apt_lists_ready") is False:
            result["hint"] = "软件源索引为空，尚未更新缓存，请先执行 apt update，再重新检查"
        elif check.get("pending_updates") == 0 and not upgrade_all:
            result["hint"] = "当前没有待更新包，无需执行 --apply"
        elif upgrade_all:
            result["hint"] = ("dry-run，未执行。全部系统更新可能短暂重启服务，"
                              "确认后：sudo tuxmend update --all --apply")
        else:
            result["hint"] = "dry-run，未执行。确认后：sudo tuxmend update --apply"
        auto = check.get("auto_update") or {}
        if auto and not auto.get("enabled"):
            result["hint"] += "。自动安全更新未开启，可执行 tuxmend update --auto on"
        return result

    blockers = _update_blockers(check)
    if upgrade_all and check["pkg_manager"] == "pacman":
        blockers.append("pacman 全量更新也永不自动执行")
    if blockers:
        result.update(refused=True, blockers=blockers)
        return result

    pm = check["pkg_manager"]
    env = list(APT_NONINTERACTIVE)
    steps = []
    if pm == "apt-get":
        try:
            if upgrade_all:
                _apt_config_dump()
            else:
                policy = _apt_security_policy()
        except ValueError as exc:
            result.update(refused=True, blockers=[str(exc)])
            return result
        refresh = env + ["apt-get", "update", "-o", "APT::Update::Error-Mode=any"]
        code, out, err = run(refresh, timeout=1800)
        result["results"].append({"cmd": " ".join(refresh), "code": code,
                                  "output": (err or out)[-1000:]})
        if code or _apt_lists_uninitialized():
            result.update(refused=True, blockers=["apt-get update 失败或刷新后索引为空"])
            return result
        check = result["check"] = update_check()
        if upgrade_all:
            steps.append(env + ["apt-get", "-y"] + APT_CONF_GUARD + ["upgrade"])
        else:
            check["note"] = policy[-1]
            try:
                selected = _apt_install_security(policy)
            except ImportError:
                result.update(refused=True, blockers=["无法加载系统 python3-apt，拒绝安装"])
                return result
            except Exception as exc:  # apt_pkg 及不同版本的 python-apt 异常类型不同
                result.update(refused=True, blockers=[f"APT 安全事务失败：{exc}"])
                return result
            check["security_packages"] = list(selected)
            check["security_updates"] = len(selected)
            result["results"].append({"cmd": "APT 安全更新", "code": 0,
                                      "output": " ".join(f"{p}={v}" for p, v in selected.items())
                                      or "没有可安装的安全更新"})
    else:  # dnf / yum
        if upgrade_all:
            steps.append([pm, "upgrade", "-y"])
        else:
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


def do_apt_refresh(apply=False):
    """刷新 APT 软件源索引。默认 dry-run；索引为空时 doctor/面板会先走这一步。"""
    result = {"applied": False, "refused": False, "plan": ["apt-get update"],
              "results": [], "error": None, "hint": None}
    if pkg_manager() != "apt-get":
        result.update(refused=True, error="当前不是 apt 系统，无需刷新 APT 索引")
        return result
    if not apply:
        result["hint"] = "dry-run，未执行。确认后：sudo apt-get update"
        return result
    if os.geteuid() != 0:
        result.update(refused=True, error="需要 root：sudo apt-get update")
        return result
    cmd = list(APT_NONINTERACTIVE) + ["apt-get", "update"]
    code, out, err = run(cmd, timeout=300)
    result["results"].append({"cmd": " ".join(cmd), "code": code,
                              "output": (out or err)[-1000:]})
    result["applied"] = code == 0
    if code != 0:
        result["error"] = f"apt-get update 失败（exit={code}）"
    result["apt_lists_ready"] = not _apt_lists_uninitialized()
    return result


def print_update(r):
    c = r["check"]
    print(f"包管理器 {c['pkg_manager'] or '未找到'}  运行内核 {c['kernel_running']}")
    if c["pending_updates"] is None:
        if c.get("apt_lists_ready") is False:
            print("待更新 未知（软件源索引为空，请先执行 apt update）")
        else:
            print("待更新 未知（查不到）")
    else:
        line = f"待更新 {c['pending_updates']} 个"
        if c["security_updates"] is not None:
            line += f"，其中安全更新 {c['security_updates']} 个"
        print(line)
        pkgs = c.get("pending_packages") or c.get("pending_packages_sample") or []
        if pkgs:
            print("  待更新包：" + ", ".join(pkgs[:20])
                  + (" …" if len(pkgs) > 20 else ""))
        sec = c.get("security_packages") or []
        if sec:
            print("  安全更新包：" + ", ".join(sec[:20])
                  + (" …" if len(sec) > 20 else ""))
    if c["note"]:
        print(f"  注：{c['note']}")
    auto = c.get("auto_update") or {}
    if auto:
        print("自动安全更新：" + (auto.get("detail") or ("已开启" if auto.get("enabled") else "未开启")))
    print(f"模式：{'全部系统更新' if r.get('upgrade_all') else '仅安全补丁（推荐）'}")
    if c["reboot"]["required"]:
        print(f"重启 需要：{c['reboot']['detail']}")
    else:
        print("无需重启")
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
    if r["applied"] and c["pkg_manager"] == "apt-get" and not r.get("upgrade_all") and not c.get("security_updates"):
        print("没有可安装的安全更新")
    elif r["applied"]:
        kind = "全部系统更新" if r.get("upgrade_all") else "安全更新"
        print(f"{kind}已安装。剩余待更新 {r['pending_after']} 个；"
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
            # 连接 UDP 套接字，由内核只接收指定 DNS 地址和端口的响应。
            sock.connect((server, 53))
            sock.send(packet)
            data = sock.recv(2048)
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
    if not flags & 0x8000:
        return {"server": server, "ok": False, "ms": ms, "error": "不是 DNS 响应"}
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
        warns = [f for f in check.get("findings") or [] if f.get("status") == "warn"]
        tests = check.get("resolution_tests") or []
        ok_count = sum(1 for t in tests if t.get("ok"))
        if tests and ok_count == len(tests) and not warns:
            result["hint"] = "解析正常，当前 DNS 工作正常，无需修改"
        else:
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
    systemd_ok = Path("/run/systemd/system").is_dir()
    fix = ("sudo timedatectl set-ntp true   # 开启 NTP 对时；时区不对再加 "
           "sudo timedatectl set-timezone Asia/Shanghai") if systemd_ok else None
    if which("timedatectl"):
        code, out, err = run(["timedatectl", "show", "-p", "NTPSynchronized",
                              "-p", "NTP", "-p", "Timezone"], timeout=10)
        props = dict(line.split("=", 1) for line in (out or "").splitlines() if "=" in line)
        if props.get("NTPSynchronized") == "yes":
            return _check("时间同步", "green",
                          f"NTP 已同步，时区 {props.get('Timezone', '未知')}")
        if props:
            return _check("时间同步", "yellow",
                          f"NTP 未同步（NTP={props.get('NTP', '?')}，"
                          f"时区 {props.get('Timezone', '未知')}），"
                          "时间不准会影响证书、日志和定时任务", fix)
        if not systemd_ok:
            return _check("时间同步", "yellow",
                          "timedatectl 已安装，但当前环境未运行 systemd/D-Bus，无法对时")
        if code != 0:
            return _check("时间同步", "yellow",
                          f"timedatectl 执行失败：{(err or out or '无输出')[:120]}",
                          fix)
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
    if not systemd_ok:
        return _check("时间同步", "yellow",
                      "当前环境未运行 systemd，且没有 chronyc/ntpstat，无法确认对时")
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
    systemd_ok = m.get("systemd")
    if systemd_ok is None:
        systemd_ok = bool(which("systemctl") and Path("/run/systemd/system").is_dir())
    if not systemd_ok:
        checks.append(_check("systemd 服务", "yellow",
                             "当前环境未运行 systemd，已跳过"))
    else:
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
            if pkg_manager() == "apt-get" and _apt_lists_uninitialized():
                checks.append(_check(
                    "系统更新", "yellow",
                    "软件源索引为空，尚未更新缓存，请先执行 apt update",
                    "sudo apt-get update   # 先刷新软件源索引"))
            else:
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
    if update.get("apt_lists_ready") is False:
        level = "yellow"
        detail = "软件源索引为空，尚未更新缓存，请先执行 apt update"
    elif pending == 0 and not reboot:
        detail = "0 个待更新"
    auto = update.get("auto_update") or {}
    if auto and not auto.get("enabled") and level == "green":
        level = "yellow"
        detail += "；自动安全更新未开启"
    fix = update.get("fix_cmd")
    if not fix:
        if update.get("apt_lists_ready") is False:
            fix = "sudo apt-get update   # 先刷新软件源索引"
        elif reboot and not pending:
            fix = "sudo reboot   # 挑业务低峰重启"
        elif pending:
            fix = "sudo tuxmend update --apply   # 只装安全更新，带安全门"
        elif auto and not auto.get("enabled"):
            fix = "sudo tuxmend update --auto on --apply   # 或在 Web 面板打开自动安全更新"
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
    tests = dns.get("resolution_tests") or []
    resolution_ok = bool(tests) and all(t.get("ok") for t in tests)
    if dns.get("ok") is True or resolution_ok:
        if not _warn:
            level = "green"
    fix = dns.get("fix_cmd")
    if not fix and level != "green":
        fix = "tuxmend dns   # 先看诊断；确认需要时再用 sudo tuxmend dns --apply（备份+回滚）"
    if level == "green":
        fix = None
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
            and i.get("item") not in ("待更新软件包", "systemd 失败服务", "暴露端口",
                                      "fail2ban", "自动安全更新", "内核网络安全")]
    for special, fix in (
        ("fail2ban", "sudo tmd security fail2ban --apply"),
        ("自动安全更新", "sudo tmd security auto-updates --apply"),
        ("内核网络安全", "sudo tmd security net --apply"),
    ):
        hit = next((i for i in items if i.get("item") == special), None)
        if not hit:
            continue
        level = _norm_level(hit["status"])
        checks.append(_check(special, level, hit["detail"],
                             fix if level != "green" else None))
    if ssh:
        level = max((_norm_level(i["status"]) for i in ssh),
                    key=lambda lv: {"green": 0, "yellow": 1, "red": 2}[lv])
        checks.append(_check(
            "SSH 安全", level, "；".join(f"{i['item']}：{i['detail']}" for i in ssh),
            "sudo tmd ssh status   # 先看端口/密钥；确认密钥能登录后再 "
            "sudo tmd ssh harden --disable-password --root prohibit-password --apply"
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
            fix = "sudo tmd security fail2ban --apply"
        elif any("自动安全更新" in i["item"] for i in bad):
            fix = "sudo tmd security auto-updates --apply"
        elif bad:
            fix = "跑 audit 看每项详情"
        checks.append(_check("其他安全巡检", level, detail, fix))


def _doctor_from_ports(checks, ports_data=None):
    try:
        report = ports_data if isinstance(ports_data, dict) else ports_report()
    except Exception:  # noqa: BLE001
        checks.append(_check("暴露端口", "yellow", "端口检查失败，可手动跑 tuxmend ports"))
        return
    high = report.get("high_risk") or []
    if high:
        detail = "；".join(
            f"{r.get('port')}/{r.get('proto')} {r.get('service') or ''} "
            f"{(r.get('risk') or '').replace('🔴 ', '')}".strip()
            for r in high[:6])
        checks.append(_check(
            "暴露端口", "red", detail,
            "sudo tuxmend ports   # 核对后在安全组/防火墙关闭高危端口，或改绑 127.0.0.1"))
        return
    warns = [r for r in (report.get("listening") or []) if r.get("risk_level") == "warn"]
    if warns:
        detail = "；".join(f"{r.get('port')}/{r.get('proto')} {r.get('risk') or ''}"
                          for r in warns[:6])
        checks.append(_check("暴露端口", "yellow", detail,
                             "sudo tuxmend ports   # 核对这些监听是否必须对公网"))
    else:
        checks.append(_check("暴露端口", "green", "未发现公网高危监听"))


def _doctor_from_logins(report, checks):
    if not report:
        return
    if report.get("unreadable"):
        checks.append(_check("登录日志", "yellow",
                             report.get("note") or "无权读取或无登录日志"))
        return
    if report.get("bruteforce"):
        top = "，".join(f"{x['ip']}×{x['count']}" for x in report["bruteforce"][:5])
        checks.append(_check(
            "SSH 暴破", "red", f"高频失败来源：{top}",
            "sudo tuxmend logins   # 看来源 IP；确认后可用 fail2ban 或安全组限源"))
    if report.get("new_ips"):
        checks.append(_check(
            "登录来源", "yellow",
            "新出现的成功登录 IP：" + ", ".join(report["new_ips"][:8]),
            "sudo tuxmend logins   # 核对是不是自己的新出口 IP"))
    elif report.get("success_ips") and not report.get("bruteforce"):
        checks.append(_check(
            "登录来源", "green",
            "近期成功登录 IP：" + ", ".join(report["success_ips"][:8])))


def doctor(update=None, dns=None, disk=None, monitor_data=None, audit_data=None,
           ports_data=None):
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
    _doctor_from_ports(checks, ports_data)
    _doctor_from_logins(logins_report(), checks)
    try:
        opt = optimize_report()
        n = len(opt.get("suggestions") or [])
        if n:
            checks.append(_check("系统优化", "yellow", f"{n} 项可做可逆优化"))
        else:
            checks.append(_check("系统优化", "green", "当前没有待应用的优化项"))
    except Exception:  # noqa: BLE001
        checks.append(_check("系统优化", "yellow", "优化项检查失败，可手动跑 tuxmend optimize --list"))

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
        "score_label": "综合健康分",
        "audit_score_label": "安全审计分",
        "note": "只读体检，未执行任何修复；修复命令请逐条确认后手动复制执行",
    }


def print_doctor(r):
    mark = {"green": "🟢", "yellow": "🟡", "red": "🔴"}
    print(f"{mark.get(r['level'], '⚪')} 一键体检 综合健康分 {r['score']}/100（{r['grade']} 级）"
          f"  🟢{r['counts']['green']} 🟡{r['counts']['yellow']} 🔴{r['counts']['red']}")
    if r.get("audit_score") is not None:
        print(f"安全审计分 {r['audit_score']}/100")
    print(r["conclusion"])
    for c in r["checks"]:
        print(f"{mark.get(c['level'], '⚪')} {c['name']}：{c['detail']}")
        if c.get("fix_cmd"):
            print(f"   修复：{c['fix_cmd']}")
    print(r["note"])
    print(DOCTOR_INTERACTIVE_HINT)


DOCTOR_INTERACTIVE_HINT = (
    "运行 sudo tuxmend doctor -i（或 sudo tuxmend fix）进入交互式逐项修复，改一项立刻刷新状态"
)
# 测试可注入：可调用对象或字符串迭代器。None 表示读真实 stdin。
_DOCTOR_TEST_INPUT = None


def live_doctor():
    """跑完整只读体检，供交互修复循环反复刷新。"""
    return doctor(update=update_check(), dns=dns_check(), disk=disk_report())


_LOCKOUT_CHECK_NAMES = ("SSH 安全", "防火墙", "暴露端口")
_SKIPPED_CHECK_NAMES = ("systemd 服务", "登录日志")


def classify_doctor_check(check):
    """终端交互修复与 Web 面板共用标签。
    [仅引导·防锁死] 只留给 SSH 配置、防火墙、暴露端口。
    非 systemd / 已跳过 / 只读项用 [只读/已跳过] 或 [手动核对]。
    """
    level = (check or {}).get("level")
    name = str((check or {}).get("name") or "")
    detail = str((check or {}).get("detail") or "")
    if level == "green":
        return {"kind": "ok", "action": None, "tag": "", "guide": False}
    action = _web_safe_actions_for_check(check)
    if action:
        return {"kind": "fixable", "action": action, "tag": "[可交互修复]",
                "guide": False}
    if name in _LOCKOUT_CHECK_NAMES:
        return {"kind": "guide", "action": None, "tag": "[仅引导·防锁死]",
                "guide": True, "lockout": True}
    skipped = (
        name in _SKIPPED_CHECK_NAMES
        or "已跳过" in detail
        or "未运行 systemd" in detail
        or "D-Bus" in detail
        or (name == "时间同步" and ("无法" in detail or "没找到" in detail))
    )
    tag = "[只读/已跳过]" if skipped else "[手动核对]"
    return {"kind": "guide", "action": None, "tag": tag,
            "guide": True, "lockout": False}


def interactive_issues(doc, skipped=None, include_startup=True):
    """列出当前仍需处理的红/黄项；skipped 里的项仍返回但标成已跳过。"""
    skipped = set(skipped or [])
    items = []
    for check in (doc or {}).get("checks") or []:
        if check.get("level") == "green":
            continue
        info = classify_doctor_check(check)
        key = str(check.get("name") or "")
        items.append({
            "key": key,
            "check": check,
            "kind": info["kind"],
            "action": info["action"],
            "tag": "[已跳过]" if key in skipped else info["tag"],
            "skipped": key in skipped,
            "lockout": bool(info.get("lockout")),
        })
    if include_startup and _systemd_running():
        try:
            report = startup_report()
        except Exception:  # noqa: BLE001
            report = {}
        optional = [u for u in (report.get("units") or [])
                    if u.get("class") == "optional"]
        if optional:
            key = "开机自启"
            detail = (f"{len(optional)} 个非必要开机自启可考虑关闭："
                      + ", ".join(u.get("unit") or "" for u in optional[:6]))
            items.append({
                "key": key,
                "check": _check(key, "yellow", detail, "sudo tuxmend startup"),
                "kind": "fixable",
                "action": "startup",
                "tag": "[已跳过]" if key in skipped else "[可交互修复]",
                "skipped": key in skipped,
                "units": optional,
            })
    return items


def _doctor_input_fn(input_fn=None):
    if input_fn is not None:
        return input_fn
    hook = _DOCTOR_TEST_INPUT
    if hook is None:
        return input
    if callable(hook):
        return hook
    it = iter(hook)

    def _next(_prompt=""):
        return next(it)

    return _next


def _doctor_ask(prompt, input_fn):
    try:
        return str(input_fn(prompt) or "").strip()
    except EOFError:
        raise
    except StopIteration:
        raise EOFError("interactive input exhausted") from None


def _print_interactive_header(doc, pending, skipped_n):
    counts = doc.get("counts") or {}
    print()
    print(f"综合健康分 {doc.get('score')}/100（{doc.get('grade')} 级）"
          f"  安全审计分 {doc.get('audit_score') if doc.get('audit_score') is not None else '未知'}/100")
    print(f"绿 {counts.get('green', 0)} / 黄 {counts.get('yellow', 0)} / 红 {counts.get('red', 0)}"
          f"  待处理 {pending} 项" + (f"  已跳过 {skipped_n} 项" if skipped_n else ""))
    print(doc.get("conclusion") or "")


def _print_interactive_menu(items, show_skipped=False):
    visible = [it for it in items if show_skipped or not it.get("skipped")]
    if not visible:
        print("当前没有待处理项。可输入 r 重新体检，或 q 退出。")
        return visible
    print("待处理问题：")
    for i, it in enumerate(visible, 1):
        check = it["check"]
        mark = {"green": "绿", "yellow": "黄", "red": "红"}.get(check.get("level"), "?")
        print(f"  {i}. {it['tag']} [{mark}] {check.get('name')}：{check.get('detail')}")
    return visible


def _guide_lines(item):
    check = item.get("check") or {}
    name = check.get("name") or ""
    lockout = bool(item.get("lockout")) or name in _LOCKOUT_CHECK_NAMES
    if lockout:
        lines = [
            f"「{name}」有锁死或误操作风险，tuxmend 不会自动改。",
            "请按下面步骤人工确认后再动手：",
        ]
    else:
        lines = [
            f"「{name}」需要人工核对，tuxmend 不会自动改。",
        ]
    if check.get("fix_cmd"):
        lines.append("建议命令：" + check["fix_cmd"])
    if name == "SSH 安全" or (lockout and "SSH" in name):
        lines += [
            "1. 另开一个终端，确认密钥能登录：ssh -i <密钥> user@host",
            "2. 查看现状：sudo tmd ssh status",
            "3. 预览加固：sudo tmd ssh harden --disable-password --root prohibit-password  # PermitRootLogin / PasswordAuthentication",
            "4. 确认无误后再加 --apply；改端口时先放行云安全组，旧会话先别断",
            "5. 出事立刻：sudo tmd ssh restore --apply",
        ]
    elif "防火墙" in name or "暴露端口" in name:
        lines += [
            "1. 先确认当前 SSH 端口，安全组/防火墙必须先放行它",
            "2. 高危端口优先改绑 127.0.0.1，或只对你的公网 IP 放行",
            "3. 云安全组请到控制台按 tuxmend sg 的步骤改，tuxmend 不代改",
        ]
    elif name in ("内存", "系统负载"):
        lines += [
            "1. 先看谁在吃资源，不要盲目 kill",
            "2. 确认是业务进程还是异常进程后再处理",
        ]
    elif "登录" in name or "暴破" in name:
        lines += [
            "1. 跑 sudo tuxmend logins 核对来源 IP",
            "2. 确认不是自己的新出口后，再用 fail2ban 或安全组限源",
        ]
    elif check.get("fix_cmd"):
        lines.append("请复制上方修复命令，确认影响后再手动执行。")
    elif "已跳过" in str(check.get("detail") or "") or "未运行 systemd" in str(check.get("detail") or ""):
        lines.append("当前环境无法自动处理这一项，可先跳过。")
    else:
        lines.append("请按该项说明人工核对后再决定是否处理。")
    return lines


def _interactive_preview_action(action, params=None):
    if action == "apt_update":
        plan = do_apt_refresh(apply=False)
        return {"action": action, "title": "刷新 APT 软件源索引",
                "plan": plan, "needs_root": True,
                "plain": _plain_preview("准备执行 apt-get update，只刷新索引，不安装软件包。",
                                        plan.get("plan") or [], plan.get("hint"))}
    if action == "startup":
        unit = (params or {}).get("unit")
        return _web_preview_action("startup_disable", {"unit": unit})
    return _web_preview_action(action, params or {})


def _interactive_apply_action(action, params=None):
    if action == "apt_update":
        return do_apt_refresh(apply=True)
    if action == "startup":
        return do_startup("disable", (params or {}).get("unit"), apply=True)
    return _web_apply_action(action, params or {})


def _choose_update_mode(input_fn):
    print("请选择更新方式：")
    print("  [1] 仅装安全更新（推荐）")
    print("  [2] 安装全部更新")
    print("  [0] 取消")
    choice = _doctor_ask("输入 1 / 2 / 0：", input_fn)
    if choice == "1":
        return "update"
    if choice == "2":
        return "update_all"
    return None


def _choose_startup_unit(item, input_fn):
    units = item.get("units") or []
    if not units:
        print("当前没有可关闭的非必要自启服务。")
        return None
    print("可关闭的非必要开机自启：")
    for i, unit in enumerate(units, 1):
        print(f"  {i}. {unit.get('unit')}  {unit.get('advice') or ''}")
    print("  0. 取消")
    raw = _doctor_ask("选择要关闭的编号：", input_fn)
    if raw in ("", "0"):
        return None
    if not raw.isdigit() or not (1 <= int(raw) <= len(units)):
        print("编号无效，已取消。")
        return None
    return units[int(raw) - 1].get("unit")


def _confirm_yes(input_fn):
    ans = _doctor_ask("确认执行？[y/N] ", input_fn).lower()
    return ans in ("y", "yes")


def run_doctor_interactive(input_fn=None, doctor_fn=None, apply_fn=None,
                           preview_fn=None, is_root=None, stdin_isatty=None):
    """交互式逐项修复。plain doctor / --json / 非 TTY 不会走进这里。"""
    doctor_fn = doctor_fn or live_doctor
    preview_fn = preview_fn or _interactive_preview_action
    apply_fn = apply_fn or _interactive_apply_action
    if is_root is None:
        is_root = os.geteuid() == 0
    ask = _doctor_input_fn(input_fn)
    skipped = set()
    show_skipped = False
    print("进入交互式逐项修复。不带参数的 tuxmend doctor 仍然只读。")
    try:
        doc = doctor_fn()
        while True:
            items = interactive_issues(doc, skipped)
            pending_items = [it for it in items if not it.get("skipped")]
            skipped_n = sum(1 for it in items if it.get("skipped"))
            _print_interactive_header(doc, len(pending_items), skipped_n)
            visible = _print_interactive_menu(items, show_skipped=show_skipped)
            if skipped_n and not show_skipped:
                print("已跳过的项已隐藏。输入 u 可重新显示并恢复。")
            print("输入编号处理该项，s <编号> 跳过，r 重新体检，u 显示/恢复已跳过，q 退出。")
            raw = _doctor_ask("> ", ask)
            if not raw:
                continue
            low = raw.lower()
            if low in ("q", "quit", "exit"):
                print("已退出交互修复。")
                return 0
            if low in ("r", "rescan"):
                print("正在重新体检…")
                doc = doctor_fn()
                continue
            if low in ("u", "unskip"):
                if not skipped:
                    print("当前没有已跳过的项。")
                    continue
                show_skipped = True
                print("已跳过项：")
                skipped_items = [it for it in items if it.get("skipped")]
                for i, it in enumerate(skipped_items, 1):
                    print(f"  {i}. {it['key']}")
                pick = _doctor_ask("输入要恢复的编号（直接回车返回）：", ask)
                if pick.isdigit() and 1 <= int(pick) <= len(skipped_items):
                    skipped.discard(skipped_items[int(pick) - 1]["key"])
                    print("已恢复该项。")
                show_skipped = False
                continue
            if low.startswith("s ") or low.startswith("skip "):
                num = low.split(None, 1)[1] if " " in low else ""
                if not num.isdigit() or not (1 <= int(num) <= len(visible)):
                    print("跳过失败：请用 s <编号>，编号来自当前列表。")
                    continue
                target = visible[int(num) - 1]
                skipped.add(target["key"])
                print(f"已跳过「{target['key']}」，本次会话不再列入待处理。")
                continue
            if not raw.isdigit() or not (1 <= int(raw) <= len(visible)):
                print("无法识别的输入。请输入编号、s <编号>、r、u 或 q。")
                continue
            item = visible[int(raw) - 1]
            if item.get("skipped"):
                skipped.discard(item["key"])
                print(f"已恢复「{item['key']}」。")
                continue
            if item.get("kind") != "fixable":
                print()
                for line in _guide_lines(item):
                    print(line)
                print("此项不会自动修改系统。处理完可输入 r 重新体检。")
                continue

            action = item.get("action")
            params = {}
            if action == "update":
                chosen = _choose_update_mode(ask)
                if not chosen:
                    print("已取消更新。")
                    continue
                action = chosen
            elif action == "startup":
                unit = _choose_startup_unit(item, ask)
                if not unit:
                    print("已取消关闭自启。")
                    continue
                params["unit"] = unit

            preview = preview_fn(action, params)
            print()
            print(preview.get("title") or action)
            print(preview.get("plain") or preview.get("warning") or "")
            if preview.get("warning"):
                print("注意：" + preview["warning"])
            if not is_root:
                print("当前非 root，只能预览；执行修改请运行 sudo tuxmend doctor -i")
                continue
            if not _confirm_yes(ask):
                print("已取消，未改系统。")
                continue
            before_score = doc.get("score")
            before_audit = doc.get("audit_score")
            before_pending = len(pending_items)
            result = apply_fn(action, params)
            if result.get("error") or result.get("refused"):
                print("执行未完成：" + (result.get("error")
                                      or "；".join(result.get("blockers") or [])
                                      or "已拒绝"))
            else:
                print("已执行：" + (preview.get("title") or action))
            print("正在重新体检…")
            doc = doctor_fn()
            after_items = [it for it in interactive_issues(doc, skipped)
                           if not it.get("skipped")]
            fixed = max(0, before_pending - len(after_items))
            print(f"综合健康分 {before_score} → {doc.get('score')}，"
                  f"安全审计分 {before_audit} → {doc.get('audit_score')}，"
                  f"已修复 {fixed} 项，剩余 {len(after_items)} 项")
    except EOFError:
        print("输入结束，已退出交互修复。")
        return 0
    except KeyboardInterrupt:
        print("\n已中断交互修复。")
        return 0


def doctor_interactive_allowed(stdin_isatty=None):
    if _DOCTOR_TEST_INPUT is not None:
        return True
    if stdin_isatty is None:
        stdin_isatty = sys.stdin.isatty()
    return bool(stdin_isatty)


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


def _ss_listening(deadline=None):
    """(监听列表, 错误说明)。无 ss / 执行失败时列表为空、错误非空，不假装没监听。"""
    tool = _net_tool("ss") if deadline is not None else shutil.which("ss")
    if not tool:
        return [], "没找到 ss 命令（装 iproute2：apt install iproute2 / dnf install iproute），查不到本地监听"
    try:
        timeout = _remaining(deadline) if deadline is not None else 15
        p = subprocess.run([tool, "-tulnp"], capture_output=True, text=True, timeout=timeout)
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
                        "安全组或防火墙一旦放行即公网可达")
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



# =====================================================================
# net：网络诊断（网卡/网关/DNS/公网/HTTPS/本机端口）+ 域名检查（解析/TCP/证书）
# =====================================================================

NET_TIMEOUT = 3.0
# 公网 IP 层连通：只连公共 DNS / 知名 anycast 的常用端口，不依赖 DNS
NET_IP_TARGETS = (
    ("223.5.5.5", 443, "阿里公共 DNS"),
    ("119.29.29.29", 53, "腾讯公共 DNS"),
    ("1.1.1.1", 443, "Cloudflare"),
)
NET_IP6_TARGETS = (
    ("2400:3200::1", 443, "阿里公共 DNS IPv6"),
    ("2606:4700:4700::1111", 443, "Cloudflare IPv6"),
)
# 端到端 HTTPS（DNS + TCP + TLS 校验），一个国内一个海外
NET_HTTPS_TARGETS = ("www.baidu.com", "www.cloudflare.com")
CERT_WARN_DAYS = 30
CERT_RED_DAYS = 7
_RTF_GATEWAY = 0x0002
_RTF_REJECT = 0x0200
_DOMAIN_LABEL_RE = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
_NET_MARK = {"ok": "✓", "warn": "!", "fail": "✗", "info": "i"}


def _net_finding(findings, status, item, detail, advice=""):
    findings.append({"status": status, "item": item, "detail": detail, "advice": advice})


def _net_level(findings):
    if any(f["status"] == "fail" for f in findings):
        return "red"
    if any(f["status"] == "warn" for f in findings):
        return "yellow"
    return "green"


def _net_clean(value):
    """过滤外部输入、命令输出和证书中的控制符（含双向文本控制符）。"""
    if isinstance(value, str):
        return "".join(c if c.isprintable() else "�" for c in value)
    if isinstance(value, dict):
        return {k: _net_clean(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_net_clean(v) for v in value]
    return value


def _net_timeout(value):
    if not math.isfinite(value) or not 0.5 <= value <= 15:
        raise ValueError("--timeout 必须是 0.5 到 15 秒之间的有限数值")
    return value


def _remaining(deadline):
    seconds = deadline - time.monotonic()
    if seconds <= 0:
        raise TimeoutError("诊断总预算已用尽")
    return seconds


def _net_error(exc):
    if isinstance(exc, PermissionError):
        kind, message = "permission", "无权限"
    elif isinstance(exc, (TimeoutError, socket.timeout)):
        kind, message = "timeout", "超时"
    elif isinstance(exc, ConnectionError) or getattr(exc, "errno", None) in (
            errno.ENETUNREACH, errno.EHOSTUNREACH):
        kind, message = "unreachable", "连接失败"
    else:
        kind, message = "error", "检查失败"
    return {"ok": False, "kind": kind, "error": f"{message}（{type(exc).__name__}）：{exc}"}


def _net_parallel(items, work, deadline, workers=8):
    """按输入顺序返回。系统解析器可能无法中断，避免线程池退出时无限等待。"""
    todo = queue.Queue()
    for i, item in enumerate(items):
        todo.put((i, item))
    results = [None] * todo.qsize()

    def worker():
        while time.monotonic() < deadline:
            try:
                i, item = todo.get_nowait()
            except queue.Empty:
                break
            try:
                result = work(item)
            except Exception as exc:  # 每个目标单独报告，包括意外的解析器/平台错误
                result = _net_error(exc)
            if time.monotonic() <= deadline:
                results[i] = result

    threads = [threading.Thread(target=worker, daemon=True)
               for _ in range(min(workers, len(results)))]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(max(0, deadline - time.monotonic()))
    return [r if r is not None else _net_error(TimeoutError("诊断总预算已用尽"))
            for r in results]


def _net_tool(name):
    return shutil.which(name, path="/usr/sbin:/usr/bin:/sbin:/bin")


def _net_port(value):
    if not re.fullmatch(r"[0-9]{1,5}", str(value)) or not 1 <= int(value) <= 65535:
        raise ValueError("端口必须在 1-65535 之间")
    return int(value)


# 兼容不同 Python 版本的 is_global 表，另排除转换、隧道和特殊用途前缀。
_NET_SPECIAL = tuple(map(ipaddress.ip_network, (
    "192.0.0.0/24", "192.31.196.0/24", "192.52.193.0/24", "192.88.99.0/24",
    "192.175.48.0/24", "2001::/23", "2002::/16", "2620:4f:8000::/48", "3fff::/20")))
_NET_UNICAST6 = ipaddress.ip_network("2000::/3")


def _net_public(ip):
    addr = ipaddress.ip_address(ip)
    if addr.version == 6:
        if addr.ipv4_mapped:
            addr = addr.ipv4_mapped
        elif addr not in _NET_UNICAST6:
            return False
    return (addr.is_global and not addr.is_multicast and not addr.is_reserved
            and not any(addr in prefix for prefix in _NET_SPECIAL))


def normalize_domain(value):
    """只使用 URL 的协议和 authority。裸 IPv6 带端口必须用 [地址]:端口。"""
    raw = str(value or "")
    if not raw or any(c.isspace() or not c.isprintable() for c in raw) or "\\" in raw:
        raise ValueError("目标为空或含非法字符")
    url = "://" in raw
    if not url and _is_ip(raw) and "%" not in raw:
        name = str(ipaddress.ip_address(raw))
        return name, name, None, None
    parts = urllib.parse.urlsplit(raw if url else "//" + raw)
    scheme = parts.scheme or None
    if (url and scheme not in ("http", "https")) or (not url and any(c in raw for c in "/?#")):
        raise ValueError("请使用 http/https URL、域名或 IP 地址")
    if not parts.hostname or "@" in parts.netloc or "%" in parts.netloc:
        raise ValueError("主机名无效，不接受用户信息或区域标识")
    host = parts.hostname.lower()
    if parts.netloc.startswith("["):
        if not re.fullmatch(r"\[[^]]+\](?::[0-9]+)?", parts.netloc):
            raise ValueError("IPv6 地址或端口格式错误")
        host = str(ipaddress.IPv6Address(host))
    elif not re.fullmatch(r"[^:\[\]]+(?::[0-9]+)?", parts.netloc):
        raise ValueError("主机或端口格式错误")
    port = parts.port
    if port is not None:
        port = _net_port(port)
    if host.endswith("."):
        host = host[:-1]
    if _is_ip(host):
        return host, str(ipaddress.ip_address(host)), port, scheme
    try:
        name = host.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("域名 IDNA 编码失败") from exc
    labels = name.split(".")
    if (len(name) > 253 or (len(labels) < 2 and name != "localhost") or labels[-1].isdigit()
            or not all(_DOMAIN_LABEL_RE.fullmatch(label) for label in labels)):
        raise ValueError("域名不合法，例如 example.com")
    return host, name, port, scheme


def _net_target(domain, port=None, i_own_it=False):
    shown, name, embedded, scheme = normalize_domain(domain)
    if port is not None:
        port = _net_port(port)
        if embedded is not None and embedded != port:
            raise ValueError("--port 与目标内嵌端口冲突")
    else:
        port = embedded
    if not scheme:
        scheme = "http" if port in (80, 8080) else "https"
    standard = 80 if scheme == "http" else 443
    port = _net_port(standard if port is None else port)
    local = name == "localhost" or name.endswith(".localhost")
    if not i_own_it and (port != standard or local or (_is_ip(name) and not _net_public(name))):
        raise ValueError("非公网目标或非标准端口需明确授权 --i-own-it")
    return {"domain": shown, "ascii": name, "scheme": scheme, "port": port}


def _hosts_override(name, path="/etc/hosts"):
    """/etc/hosts 里把这个域名写死了的话返回那几行的 IP。"""
    ips = []
    try:
        for line in Path(path).read_text(errors="ignore").splitlines():
            p = line.split("#", 1)[0].split()
            if len(p) >= 2 and name in (x.lower() for x in p[1:]):
                ips.append(p[0])
    except OSError:
        pass
    return ips


def _resolve_split(name, port=443, timeout=NET_TIMEOUT):
    def resolve(_):
        start = time.monotonic()
        infos = socket.getaddrinfo(name, port, type=socket.SOCK_STREAM)
        ips = list(dict.fromkeys(str(ipaddress.ip_address(i[4][0])) for i in infos
                                 if i[0] in (socket.AF_INET, socket.AF_INET6)))
        return {"v4": [ip for ip in ips if ":" not in ip],
                "v6": [ip for ip in ips if ":" in ip],
                "ms": round((time.monotonic() - start) * 1000), "error": None}

    result = _net_parallel([name], resolve, time.monotonic() + timeout)[0]
    return {"v4": [], "v6": [], "ms": None, **result}


def _net_connect(ip, port, deadline):
    # 不把原域名交给 connect，防止检查和连接之间发生第二次解析。
    addr = ipaddress.ip_address(ip)
    _remaining(deadline)
    sock = socket.socket(socket.AF_INET6 if addr.version == 6 else socket.AF_INET,
                         socket.SOCK_STREAM)
    try:
        sock.settimeout(_remaining(deadline))
        sock.connect((str(addr), port))
        return sock
    except Exception:
        sock.close()
        raise


def _tcp_probe(ip, port, timeout=NET_TIMEOUT):
    start = time.monotonic()
    try:
        with _net_connect(ip, port, start + timeout):
            result = {"ok": True, "error": None}
    except OSError as exc:
        result = _net_error(exc)
    return dict(result, ms=round((time.monotonic() - start) * 1000))


def _https_head_status(sock, host, port=443, scheme="https", deadline=None):
    """只请求 /，不跟随重定向。状态行最多 4096 字节。"""
    authority = f"[{host}]" if ":" in host else host
    if port != (443 if scheme == "https" else 80):
        authority += f":{port}"
    try:
        if deadline is not None:
            sock.settimeout(_remaining(deadline))
        sock.sendall((f"HEAD / HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: tuxmend-net\r\n"
                      "Connection: close\r\n\r\n").encode("ascii"))
        line = bytearray()
        while len(line) < 4096:
            if deadline is not None:
                sock.settimeout(_remaining(deadline))
            chunk = sock.recv(min(512, 4096 - len(line)))
            if not chunk:
                break
            line.extend(chunk)
            if b"\n" in line:
                match = re.match(rb"HTTP/1\.[01] ([1-5][0-9]{2})(?: [^\r\n]*)?\r\n", line)
                return int(match[1]) if match and int(match[1]) >= 200 else None
    except OSError:
        pass
    return None


def _der_read(buf, pos, limit=None, expected=None):
    """读一个单字节 tag 的 DER TLV，不能越过父节点。"""
    if limit is None:
        limit = len(buf)
    if not 0 <= pos <= limit - 2 or limit > len(buf):
        raise ValueError("DER 头截断")
    tag, length = buf[pos:pos + 2]
    if tag == 0 or tag & 31 == 31 or (expected is not None and tag != expected):
        raise ValueError("DER 类型不符")
    pos += 2
    if length & 128:
        n = length & 127
        if not 1 <= n <= 4 or pos + n > limit or not buf[pos]:
            raise ValueError("DER 长度非法")
        length = int.from_bytes(buf[pos:pos + n], "big")
        if length < 128:
            raise ValueError("DER 长度非最短编码")
        pos += n
    if pos + length > limit:
        raise ValueError("DER 内容截断")
    return tag, pos, pos + length


def _der_time(tag, raw):
    if tag == 0x17 and re.fullmatch(rb"[0-9]{12}Z", raw):
        raw = (b"20" if int(raw[:2]) < 50 else b"19") + raw
    elif tag != 0x18 or not re.fullmatch(rb"[0-9]{14}Z", raw):
        raise ValueError("证书时间格式无效")
    dt = datetime.datetime.strptime(raw.decode("ascii"), "%Y%m%d%H%M%SZ")
    return calendar.timegm(dt.timetuple())


def _der_cert_validity(der):
    """仅提取有效期，不能用于判断证书是否可信。"""
    _, start, end = _der_read(der, 0, expected=0x30)
    if end != len(der):
        raise ValueError("DER 证书尾部多余数据")
    _, pos, limit = _der_read(der, start, end, 0x30)
    tag, a, b = _der_read(der, pos, limit)
    if tag == 0xA0:
        _, x, y = _der_read(der, a, b, 2)
        if y != b or y - x != 1 or der[x] > 2:
            raise ValueError("证书版本无效")
        pos = b
    _, a, pos = _der_read(der, pos, limit, 2)
    if pos == a:
        raise ValueError("缺少证书序列号")
    for _ in range(2):  # signature, issuer
        _, _, pos = _der_read(der, pos, limit, 0x30)
    _, pos, end = _der_read(der, pos, limit, 0x30)
    t1, a, b = _der_read(der, pos, end)
    t2, c, d = _der_read(der, b, end)
    if d != end:
        raise ValueError("有效期字段多余数据")
    before, after = _der_time(t1, der[a:b]), _der_time(t2, der[c:d])
    if before > after:
        raise ValueError("证书有效期顺序错误")
    return before, after


def _name_attr(name_tuple, key):
    for rdn in name_tuple or ():
        for k, v in rdn:
            if k == key:
                return v
    return None


def _cert_probe_ctx():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_default_certs()
    return ctx


def _fetch_cert_unverified(host, ip, port, deadline):
    """仅在验证失败后读取补充信息，不发送应用数据。"""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with _net_connect(ip, port, deadline) as raw:
        raw.settimeout(_remaining(deadline))
        with ctx.wrap_socket(raw, server_hostname=host) as sock:
            return sock.getpeercert(binary_form=True)


def _tls_probe(host, ip, port=443, timeout=NET_TIMEOUT):
    start = time.monotonic()
    deadline = start + timeout
    res = {"ip": ip, "ok": False, "verified": False, "verify_error": None,
           "verify_code": None, "error": None, "tls_version": None,
           "not_before": None, "not_after": None, "days_left": None,
           "http_status": None, "ms": None}
    try:
        ctx = _cert_probe_ctx()
        with _net_connect(ip, port, deadline) as raw:
            raw.settimeout(_remaining(deadline))
            with ctx.wrap_socket(raw, server_hostname=host) as sock:
                cert = sock.getpeercert() or {}
                res.update(ok=True, verified=True, tls_version=sock.version(),
                           cipher=(sock.cipher() or [None])[0],
                           ms=round((time.monotonic() - start) * 1000),
                           subject_cn=_name_attr(cert.get("subject"), "commonName"),
                           issuer=(_name_attr(cert.get("issuer"), "organizationName")
                                   or _name_attr(cert.get("issuer"), "commonName")),
                           san_count=len(cert.get("subjectAltName") or ()))
                for src, dest in (("notBefore", "not_before"), ("notAfter", "not_after")):
                    if cert.get(src):
                        res[dest] = ssl.cert_time_to_seconds(cert[src])
                res["http_status"] = _https_head_status(sock, host, port, deadline=deadline)
    except ssl.SSLCertVerificationError as exc:
        res["verify_error"] = res["error"] = getattr(exc, "verify_message", None) or str(exc)
        res["verify_code"] = getattr(exc, "verify_code", None)
        try:
            der = _fetch_cert_unverified(host, ip, port, deadline)
            res["not_before"], res["not_after"] = _der_cert_validity(der)
            res["unverified_retry"] = True
        except (ValueError, TypeError, OSError) as retry:
            res["retry_error"] = str(retry)
    except (OSError, ValueError) as exc:
        res.update(_net_error(exc))
    if res["not_after"] is not None:
        delta = res["not_after"] - time.time()
        res.update(days_left=math.trunc(delta / 86400), expired=delta < 0)
    return res


def _verify_advice(code, msg):
    msg_l = (msg or "").lower()
    if code == 10 or "expired" in msg_l:
        return "证书已过期：立刻续签（certbot renew / 云厂商控制台重新签发）并重载 Web 服务"
    if code == 9 or "not yet valid" in msg_l:
        return "证书尚未生效，请核对本机时间和证书起始日期"
    if code == 62 or "hostname mismatch" in msg_l:
        return "证书里没有这个域名：检查 Web 服务的 server_name/证书是否签了该域名（含 www 与裸域名）"
    if code in (18, 19) or "self-signed" in msg_l or "self signed" in msg_l:
        return "检测到自签名证书，请向服务管理员核实证书链和受信任的根证书"
    if code == 20 or "local issuer" in msg_l:
        return ("找不到签发者：服务器多半没配中间证书（nginx 用 fullchain.pem），"
                "或本机缺 ca-certificates（apt install ca-certificates）")
    return "按报错核对证书链与域名"


def _domain_tls_findings(findings, tls, warn_days):
    for t in tls:
        ip = t["ip"]
        if t.get("verify_error"):
            _net_finding(findings, "fail", "证书校验", f"{ip}：{t['verify_error']}",
                         _verify_advice(t.get("verify_code"), t["verify_error"]))
        elif not t["ok"]:
            status = "warn" if any(other["ok"] for other in tls) else "fail"
            _net_finding(findings, status, "TLS", f"{ip}：{t['error']}")
        else:
            version = t.get("tls_version")
            _net_finding(findings, "warn" if version in ("TLSv1", "TLSv1.1") else "ok",
                         "TLS", f"{ip} {version}，证书验证通过")
        days = t.get("days_left")
        if days is None:
            if t["ok"]:
                _net_finding(findings, "warn", "证书到期", f"{ip} 未获取有效期")
            continue
        expiry = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(t["not_after"]))
        if t.get("expired"):
            detail = f"已过期 {-days} 天" if days else "已过期不足 1 天"
        else:
            detail = f"剩余 {days} 天" if days else "剩余不足 1 天"
        if t.get("unverified_retry"):
            detail += "（第二次握手的未验证证书，可能与首次不同）"
        status = "fail" if days < CERT_RED_DAYS else "warn" if days < warn_days else "ok"
        _net_finding(findings, "info" if not t["verified"] else status, "证书到期",
                     f"{ip} {detail}，到期时间 {expiry}，签发者 {t.get('issuer') or '未知'}")


def _domain_endpoint(target, ip, deadline):
    host, port = target["ascii"], target["port"]
    # 套接字先于工作线程超时，给异常处理和返回前面各层的结果留出时间。
    deadline -= 0.02
    tcp = dict(_tcp_probe(ip, port, _remaining(deadline)), ip=ip)
    result = {"tcp": tcp}
    if not tcp["ok"]:
        return result
    if target["scheme"] == "https":
        try:
            result["tls"] = _tls_probe(host, ip, port, _remaining(deadline))
        except Exception as exc:
            result["tls"] = dict(_net_error(exc), ip=ip, verified=False)
        if not result["tls"]["ok"]:
            return result
        status = result["tls"]["http_status"]
    else:
        try:
            with _net_connect(ip, port, deadline) as sock:
                status = _https_head_status(sock, host, port, "http", deadline)
        except Exception as exc:
            result["http"] = dict(_net_error(exc), ip=ip, status=None)
            return result
    result["http"] = {"ip": ip, "status": status, "ok": status is not None and status < 500}
    return result


def _domain_report(target, deadline, i_own_it, warn_days, max_ips=3):
    name, port = target["ascii"], target["port"]
    findings = []
    result = dict(target, findings=findings, tcp=[], tls=[], http=[], hosts_override=[])
    if _is_ip(name):
        res = {"v4": [] if ":" in name else [name], "v6": [name] if ":" in name else [],
               "ms": 0, "error": None}
    else:
        result["hosts_override"] = _hosts_override(name)
        if result["hosts_override"]:
            _net_finding(findings, "info", "hosts", "本机 hosts 包含该域名，请核对静态记录")
        res = _resolve_split(name, port, _remaining(deadline))
    result["resolve"] = res
    ips, blocked = [], []
    for family in ("v4", "v6"):
        allowed = []
        for value in res[family]:
            addr = str(ipaddress.ip_address(value))
            if "%" in addr or (not i_own_it and not _net_public(addr)):
                blocked.append(addr)
            else:
                allowed.append(addr)
        ips.extend(allowed[:max_ips])
    result["blocked"] = blocked
    if blocked:
        _net_finding(findings, "warn" if ips else "fail", "地址策略",
                     "已跳过非公网或带区域标识的地址：" + ", ".join(blocked),
                     "仅在有授权时使用 --i-own-it，不支持区域标识")
    if res.get("error") or not (ips or blocked):
        _net_finding(findings, "fail", "解析", res.get("error") or "没有 A/AAAA 记录")
    elif ips:
        _net_finding(findings, "ok", "解析", f"选中 {', '.join(ips)}（{res.get('ms')}ms）")
        probes = _net_parallel(ips, lambda ip: _domain_endpoint(target, ip, deadline), deadline)
        for ip, probe in zip(ips, probes):
            result["tcp"].append(probe["tcp"] if "tcp" in probe else dict(probe, ip=ip))
            for layer in ("tls", "http"):
                if layer in probe:
                    result[layer].append(probe[layer])
        up = sum(t["ok"] for t in result["tcp"])
        for tcp in result["tcp"]:
            status = "ok" if tcp["ok"] else "warn" if up else "fail"
            detail = f"{tcp.get('ms')}ms" if tcp["ok"] else tcp["error"]
            _net_finding(findings, status, f"TCP {port}", f"{tcp['ip']} {detail}")
        _domain_tls_findings(findings, result["tls"], warn_days)
        for h in result["http"]:
            code = h["status"]
            detail = f"HEAD / 返回 {code}" if code else h.get("error") or "未读到有效 HTTP 状态行"
            _net_finding(findings, "ok" if h["ok"] else "warn", "HTTP", f"{h['ip']} {detail}")
    return dict(result, level=_net_level(findings))


def _domain_batch(targets, deadline, i_own_it=False, warn_days=CERT_WARN_DAYS):
    def check(target):
        return _domain_report(target, deadline - 0.01, i_own_it, warn_days)

    reports = _net_parallel(targets, check, deadline, workers=10)
    for target, report in zip(targets, reports):
        if "level" not in report:
            report.update(target, level="red", findings=[], tcp=[], tls=[], http=[], blocked=[])
            _net_finding(report["findings"], "fail", "目标检查", report["error"])
    return reports


def domain_check(domain, port=None, timeout=NET_TIMEOUT, warn_days=CERT_WARN_DAYS,
                 i_own_it=False):
    target = _net_target(domain, port, i_own_it)
    deadline = time.monotonic() + _net_timeout(timeout)
    return _domain_batch([target], deadline, i_own_it, warn_days)[0]


def _default_routes(path, v6, errors):
    """读取失败交给调用者报告。单行损坏不丢掉同表的有效路由。"""
    routes = []
    for line in Path(path).read_text(errors="replace").splitlines():
        p = line.split()
        if not p or p[0] == "Iface":
            continue
        try:
            if v6:
                if p[0] != "0" * 32 or p[1] != "00" or p[9] == "lo":
                    continue
                flags, metric, iface = int(p[8], 16), int(p[5], 16), p[9]
                gw = ipaddress.IPv6Address(bytes.fromhex(p[4]))
            else:
                if p[1] != "00000000" or p[7] != "00000000":
                    continue
                flags, metric, iface = int(p[3], 16), int(p[6]), p[0]
                gw = ipaddress.IPv4Address(bytes.fromhex(p[2])[::-1])
            if not flags & 1 or flags & _RTF_REJECT:
                continue
            if metric < 0 or "/" in iface or iface in (".", ".."):
                raise ValueError("无效路由")
            gateway = str(gw) if not gw.is_unspecified and (v6 or flags & _RTF_GATEWAY) else None
            routes.append({"iface": iface, "gateway": gateway, "metric": metric})
        except (IndexError, ValueError):
            if errors is not None:
                errors.append("路由记录损坏")
    return sorted(routes, key=lambda r: r["metric"])


def _default_routes_v4(path="/proc/net/route", errors=None):
    return _default_routes(path, False, errors)


def _default_routes_v6(path="/proc/net/ipv6_route", errors=None):
    return _default_routes(path, True, errors)


def _iface_state(iface):
    base = Path("/sys/class/net") / iface
    info = {"name": iface, "operstate": None, "mtu": None, "carrier": None}
    for key in ("operstate", "mtu", "carrier"):
        try:
            info[key] = (base / key).read_text(errors="replace").strip()
        except OSError:
            pass
    return info


def _iface_addrs(deadline):
    """{iface: [cidr, ...]}，只要 global 作用域地址；没有 ip 命令时返回 {}。"""
    out = {}
    tool = _net_tool("ip")
    if not tool:
        return out
    code, text, _ = run([tool, "-o", "addr", "show"], timeout=_remaining(deadline))
    if code != 0:
        return out
    for line in text.splitlines():
        p = line.split()
        if len(p) < 4 or p[2] not in ("inet", "inet6") or "global" not in p:
            continue
        out.setdefault(p[1].split("@")[0], []).append(p[3])
    return out


def _source_ip(family, probe):
    """本机访问公网时用的源地址。UDP connect 只查路由表，不发任何报文。"""
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as s:
            s.connect((probe, 53))
            return s.getsockname()[0]
    except OSError:
        return None


def _arp_entry(ip, iface, path="/proc/net/arp"):
    for line in Path(path).read_text(errors="replace").splitlines():
        p = line.split()
        if len(p) < 6 or p[0] != ip or p[5] != iface:
            continue
        try:
            if int(p[2], 16) & 2 and p[3] != "00:00:00:00:00:00":
                return p[3]
        except ValueError:
            continue
    return None


def _ping_once(ip, iface, timeout=1):
    tool = _net_tool("ping")
    if not tool:
        return {"ok": False, "kind": "missing", "error": "未安装 ping"}
    cmd = [tool] + (["-6"] if ":" in ip else [])
    cmd += ["-n", "-I", iface, "-c", "1", "-W", "1", ip]
    code, out, err = run(cmd, timeout=timeout)
    if code == 0:
        m = re.search(r"time[=<](\d+(?:\.\d+)?)\s*ms", out)
        return {"ok": True, "ms": float(m[1]) if m else None}
    msg = err or out
    if re.search("not permitted|permission denied|权限|不允许", msg, re.I):
        return _net_error(PermissionError(msg[:160]))
    if code == 1 and not err:
        return {"ok": False, "kind": "no_reply", "error": "未收到 ICMP 回应"}
    return {"ok": False, "kind": "error", "error": "ping 检查失败：" + msg[:160]}


def _net_routes(report, deadline):
    routes, errors = {}, {}

    def read(reader):
        broken = []
        rows = reader(errors=broken)
        return {"routes": rows, "error": f"{len(broken)} 条路由记录损坏" if broken else None}

    readers = {"v4": _default_routes_v4, "v6": _default_routes_v6}
    for fam, result in zip(readers, _net_parallel(readers.values(), read, deadline)):
        routes[fam] = result.get("routes", [])
        if result.get("error"):
            errors[fam] = result["error"]
            _net_finding(report["findings"], "warn", f"IP{fam} 路由", errors[fam])
        if routes[fam]:
            main = routes[fam][0]
            equal = sum(r["metric"] == main["metric"] for r in routes[fam])
            _net_finding(report["findings"], "ok" if equal == 1 else "info", f"IP{fam} 默认路由",
                         f"{main['iface']} 经 {main['gateway'] or '直连'}，最低 metric {main['metric']}"
                         + (f"（同优先级 {equal} 条）" if equal > 1 else ""))
    report.update(routes=routes, route_errors=errors)
    if not any(routes.values()):
        detail = "路由表信息不完整" if errors else "未发现可用默认路由"
        _net_finding(report["findings"], "warn", "默认路由", detail, "检查 ip rule 和 ip route show table all")


def _net_interfaces(v4, v6, deadline):
    src = {"v4": _source_ip(socket.AF_INET, "223.5.5.5") if v4 else None,
           "v6": _source_ip(socket.AF_INET6, "2400:3200::1") if v6 else None}
    names = sorted({route["iface"] for route in v4 + v6})
    addrs = _iface_addrs(deadline)
    states = [dict(_iface_state(name), name=name, addrs=addrs.get(name, [])) for name in names]
    return {"interfaces": states, "source_ip": src}


def _net_gateway(route, deadline):
    ip, iface = route["gateway"], route["iface"]
    ping = _ping_once(ip, iface, min(1.5, _remaining(deadline)))
    result = {"ip": ip, "iface": iface, "ping": ping, "mac": None}
    if ":" not in ip:
        try:
            result["mac"] = _arp_entry(ip, iface)
        except OSError as exc:
            result["arp_error"] = _net_error(exc)["error"]
    return result


def _proc_net_listening(base="/proc/net"):
    rows, errors = {}, []
    for table, width in (("tcp", 4), ("tcp6", 16)):
        try:
            lines = (Path(base) / table).read_text(errors="replace").splitlines()
        except OSError as exc:
            errors.append(f"{table} {_net_error(exc)['error']}")
            continue
        for line in lines:
            p = line.split()
            if not p or p[0] == "sl":
                continue
            try:
                if p[3] != "0A":
                    continue
                addr_hex, port_hex = p[1].split(":")
                raw = bytes.fromhex(addr_hex)
                if len(raw) != width or len(port_hex) != 4:
                    raise ValueError("地址或端口长度错误")
                if sys.byteorder == "little":
                    raw = b"".join(raw[i:i+4][::-1] for i in range(0, width, 4))
                addr = str(ipaddress.ip_address(raw))
                port = _net_port(int(port_hex, 16))
            except (IndexError, ValueError):
                errors.append(f"{table} 监听记录损坏")
                continue
            exposure = _exposure(addr)
            level, risk = _port_risk(port, exposure)
            rows[addr, port] = dict(proto="tcp", addr=addr, port=port, process="",
                                    exposure=exposure, risk_level=level, risk=risk)
    return list(rows.values()), sorted(set(errors))


def _expected_ports(rows, deadline):
    ports = {r["port"] for r in rows if r["proto"] == "tcp"
             and "sshd" in (r.get("process") or "").split(",")}
    conn = os.environ.get("SSH_CONNECTION", "").split()
    if len(conn) == 4 and re.fullmatch("[0-9]{1,5}", conn[3]):
        ports.add(int(conn[3]))
    info = _ssh_socket_info(deadline=deadline)
    if info.get("active"):
        ports.update(info.get("runtime", info.get("listen")) or [])
    return sorted(p for p in ports if 1 <= p <= 65535)


def _net_ports(ports, deadline):
    rows, error = _ss_listening(deadline=deadline)
    errors = []
    if error:
        rows, errors = _proc_net_listening()
    if ports is None:
        ports = _expected_ports(rows, deadline)
    by_port = {}
    for row in rows:
        if row["proto"] == "tcp":
            by_port.setdefault(row["port"], []).append(row)
    checks, endpoints = [], []
    for port in ports:
        mine = by_port.get(port, [])
        addrs = sorted({r["addr"] for r in mine})
        check = {"port": port, "listening": True if mine else None if errors else False,
                 "addrs": addrs, "connections": [],
                 "process": sorted({r["process"] for r in mine if r.get("process")}),
                 "loopback": bool(mine) and all(r["exposure"] == "loopback" for r in mine)}
        checks.append(check)
        for addr in addrs:
            local = {"*": ["127.0.0.1", "::1"], "0.0.0.0": ["127.0.0.1"], "::": ["::1"]}
            for ip in local.get(addr, [addr]):
                endpoints.append((check, ip))

    def connect(pair):
        check, ip = pair
        return _tcp_probe(ip, check["port"], min(1.5, _remaining(deadline)))

    for (check, ip), res in zip(endpoints, _net_parallel(endpoints, connect, deadline)):
        check["connections"].append(dict(res, ip=ip))
    return {"source": "proc" if error else "ss", "ss_error": error, "errors": errors,
            "listening_count": len(rows), "checks": checks,
            "public_count": sum(r["exposure"] == "public" for r in rows),
            "high_risk": [f"{r['port']}/{r['proto']}" for r in rows if r.get("risk_level") == "high"]}


def _port_findings(findings, ports):
    if ports.get("error"):
        _net_finding(findings, "warn", "监听检查", ports["error"])
        return
    status = "warn" if ports["errors"] or ports["high_risk"] else "ok"
    detail = f"{ports['source']} 可见 {ports['listening_count']} 条监听，通配或公网地址 {ports['public_count']} 条"
    if ports["high_risk"]:
        detail += "，高风险 " + ", ".join(ports["high_risk"])
    if ports["ss_error"]:
        detail += f"（{ports['ss_error']}，已回退到 TCP 表）"
    _net_finding(findings, status, "监听概况", detail + " ".join(ports["errors"]))
    for c in ports["checks"]:
        item = f"TCP {c['port']}"
        if c["listening"] is None:
            _net_finding(findings, "warn", item, "监听表不完整，无法判断")
        elif not c["listening"]:
            _net_finding(findings, "fail", item, "未发现监听，请核对服务和端口")
        else:
            failed = [f"{x['ip']} {x['error']}" for x in c["connections"] if not x["ok"]]
            detail = (", ".join(c["process"]) or "进程名不可见") + " 监听 " + ", ".join(c["addrs"])
            if c["loopback"]:
                detail += "（仅本机，管理服务和数据库通常适合保留此设置）"
            _net_finding(findings, "warn" if failed else "ok", item,
                         detail + ("，本机探测：" + "，".join(failed) if failed else "，本机连接成功"))


def _net_dns(deadline):
    # 直接观察系统解析路径，不另向内网 nameserver 发送测试包。
    def resolve(domain):
        r = _resolve_split(domain, 443, _remaining(deadline))
        return dict(r, domain=domain, ok=bool(r["v4"] or r["v6"]) and not r["error"])

    rc = _parse_resolv_conf()
    return {"effective_nameservers": rc["nameservers"],
            "resolution_tests": _net_parallel(TEST_DOMAINS, resolve, deadline),
            "error": rc.get("error")}


def net_check(port_spec=None, timeout=NET_TIMEOUT, https_targets=NET_HTTPS_TARGETS, dns_data=None):
    ports = parse_port_spec(port_spec) if port_spec is not None else None
    targets = [_net_target(host) for host in https_targets]
    if any(t["scheme"] != "https" for t in targets):
        raise ValueError("综合诊断仅支持标准 HTTPS 目标")
    end = time.monotonic() + _net_timeout(timeout)
    deadline = end - 0.05  # 为汇总已完成结果留时间
    findings = []
    r = {"time": time.strftime("%Y-%m-%d %H:%M:%S"), "findings": findings}
    _net_routes(r, min(deadline, time.monotonic() + timeout / 4))
    v4, v6 = r["routes"]["v4"], r["routes"]["v6"]
    gateways = [routes[0] for routes in (v4, v6) if routes and routes[0]["gateway"]]
    probes = list(NET_IP_TARGETS) + (list(NET_IP6_TARGETS) if v6 else [])
    tasks = {
        "ports": lambda: _net_ports(ports, deadline),
        "dns": lambda: dns_data if dns_data is not None else _net_dns(deadline),
        "https": lambda: _domain_batch(targets, deadline),
        "internet": lambda: _net_parallel(probes, lambda p: _tcp_probe(p[0], p[1], _remaining(deadline)),
                                          deadline),
        "gateways": lambda: _net_parallel(gateways, lambda g: _net_gateway(g, deadline), deadline),
        "interfaces": lambda: _net_interfaces(v4, v6, deadline),
    }
    data = dict(zip(tasks, _net_parallel(tasks.values(), lambda task: task(), end)))
    info = data["interfaces"]
    if info.get("error"):
        _net_finding(findings, "warn", "网卡检查", info["error"])
    r["interfaces"] = info.get("interfaces", [])
    r["source_ip"] = info.get("source_ip", {"v4": None, "v6": None})
    for st in r["interfaces"]:
        iface = st["name"]
        if st["operstate"] == "down" or st["carrier"] == "0":
            _net_finding(findings, "warn", f"网卡 {iface}", "接口关闭或无载波",
                         f"检查 ip link show dev {shlex.quote(iface)}")
        else:
            _net_finding(findings, "info", f"网卡 {iface}",
                         f"状态 {st['operstate'] or '未知'}，地址 {', '.join(st['addrs']) or '未获取'}")
    for key in ("gateways", "internet", "https"):
        if isinstance(data[key], dict):
            _net_finding(findings, "warn", key, data[key]["error"])
            data[key] = []
    r["gateways"] = data["gateways"]
    for gw in r["gateways"]:
        if "ping" not in gw:
            _net_finding(findings, "warn", "网关", gw["error"])
            continue
        ping = gw["ping"]
        detail = f"{gw['ip']} ({gw['iface']}) " + ("ping 成功" if ping["ok"] else ping["error"])
        if gw["mac"]:
            detail += f"，ARP 缓存 {gw['mac']}"
        if gw.get("arp_error"):
            detail += "，ARP " + gw["arp_error"]
        _net_finding(findings, "ok" if ping["ok"] else "warn", "网关", detail)

    r["internet"] = [dict(p, ip=ip, port=port, name=name)
                     for (ip, port, name), p in zip(probes, data["internet"])]
    for p in r["internet"]:
        detail = f"{p.get('ms')}ms" if p["ok"] else p["error"]
        _net_finding(findings, "ok" if p["ok"] else "warn", p["name"], f"{p['ip']} TCP {p['port']} {detail}")

    dns = data["dns"]
    tests = dns.get("resolution_tests") or []
    count = sum(bool(test.get("ok")) for test in tests)
    r["dns"] = {"nameservers": dns.get("effective_nameservers", []), "resolved": count,
                "tested": len(tests), "tests": tests, "error": dns.get("error")}
    detail = f"{count}/{len(tests)} 个测试域名解析成功" if tests else "没有可用的解析测试数据"
    if dns.get("error"):
        detail += "，" + dns["error"]
    status = "warn" if not tests or dns.get("error") else "fail" if not count else (
        "ok" if count == len(tests) else "warn")
    _net_finding(findings, status, "系统解析", detail, "详情见 tuxmend dns" if status != "ok" else "")

    r["https"] = data["https"]
    ip_ok = any(p["ok"] for p in r["internet"])
    reached = ip_ok or any(p["ok"] for h in r["https"] for p in h["tcp"] + h["tls"])
    good = sum(any(p["ok"] for p in h["http"]) for h in r["https"])
    for h in r["https"]:
        problems = [f["detail"] for f in h["findings"] if f["status"] in ("fail", "warn")]
        status = "ok" if not problems else "warn" if good or h["level"] == "yellow" else "fail"
        _net_finding(findings, status, "HTTPS " + h["ascii"],
                     "，".join(problems) if problems else "TLS 校验和 HEAD / 成功")
    if not reached and r["internet"]:
        uncertain = all(p.get("kind") in ("error", "permission") for p in r["internet"])
        _net_finding(findings, "warn" if uncertain else "fail", "公网连接",
                     "未确认测试目标可达，请对照路由、出站策略和探测权限")
    r["proxy_env"] = sorted(k for k in os.environ
                            if k.lower() in ("http_proxy", "https_proxy", "all_proxy", "no_proxy"))
    if r["proxy_env"]:
        _net_finding(findings, "info", "直连测试未使用代理", ", ".join(r["proxy_env"]))
    r["ports"] = data["ports"]
    _port_findings(findings, r["ports"])
    r["level"] = _net_level(findings)
    r["conclusion"] = ("至少一个公网目标可连接。" if reached else "本次未确认公网连通性。")
    if good:
        r["conclusion"] += f" {good}/{len(targets)} 个 HTTPS 站点通过证书校验并返回非 5xx 状态。"
    if r["level"] != "green":
        r["conclusion"] += " 请逐项核对异常和未完成的检查。"
    return r


def _print_findings(findings):
    for f in findings:
        print(f"[{_NET_MARK.get(f['status'], '?')}] {f['item']}：{f['detail']}")
        if f.get("advice"):
            print(f"    建议：{f['advice']}")


def print_net(r):
    mark = {"green": "🟢", "yellow": "🟡", "red": "🔴"}
    print(f"{mark.get(r.get('level'), '⚪')} 网络诊断  {r.get('time', '')}")
    _print_findings(r["findings"])
    print(r.get("conclusion") or "")
    print("只读检查，未改任何配置。域名/证书检查：tuxmend net domain <域名>")


def print_domains(results):
    mark = {"green": "🟢", "yellow": "🟡", "red": "🔴"}
    for i, r in enumerate(results):
        if i:
            print()
        title = f"[{r['domain']}]" if ":" in r["domain"] else r["domain"]
        suffix = f"（{r['ascii']}）" if r["ascii"] != r["domain"] else ""
        print(f"{mark.get(r.get('level'), '⚪')} {r['scheme']}://{title}:{r['port']}{suffix}")
        _print_findings(r["findings"])


class _NetParser(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError(message)


def _net_args(parser):
    actions = parser.add_subparsers(dest="action", required=True)
    check = actions.add_parser("check", allow_abbrev=False, help="网络诊断和本机监听检查")
    check.add_argument("--ports", help="本机 TCP 端口，如 22,80,8000-8010，默认仅核对已识别的 SSH 端口")
    domain = actions.add_parser("domain", allow_abbrev=False, help="诊断域名、IP 或 HTTP(S) URL")
    domain.add_argument("targets", nargs="+", help="1 到 10 个目标")
    domain.add_argument("--port", help="统一端口，HTTP 默认 80，HTTPS 默认 443")
    domain.add_argument("--warn-days", type=int, help="证书预警天数，默认 30，最少 7")
    domain.add_argument("--i-own-it", action="store_true", help="确认有权探测非公网地址或非标准端口")
    for action in (check, domain):
        action.add_argument("--timeout", type=float, default=NET_TIMEOUT,
                            help="整批超时预算，0.5 到 15 秒，默认 3")
        action.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON 输出")


def _net_output(action, results, as_json, error=None):
    code = 2 if error else int(any(r["level"] == "red" for r in results))
    payload = _net_clean({"action": action, "results": results, "error": error, "exit_code": code})
    if as_json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    elif error:
        print(payload["error"])
    elif action == "domain":
        print_domains(payload["results"])
    else:
        print_net(payload["results"][0])
    return code


def _net_cli(args):
    try:
        timeout = _net_timeout(args.timeout)
        if args.action == "check":
            results = [net_check(args.ports, timeout)]
        else:
            if len(args.targets) > 10:
                raise ValueError("一次最多检查 10 个目标")
            targets = [_net_target(d, args.port, args.i_own_it) for d in args.targets]
            if args.warn_days is not None:
                if args.warn_days < CERT_RED_DAYS:
                    raise ValueError("--warn-days 必须至少为 7 天")
                if not any(t["scheme"] == "https" for t in targets):
                    raise ValueError("--warn-days 仅适用于 HTTPS")
            results = _domain_batch(targets, time.monotonic() + timeout, args.i_own_it,
                                    args.warn_days or CERT_WARN_DAYS)
    except ValueError as exc:
        return _net_output(args.action, [], args.json, str(exc))
    return _net_output(args.action, results, args.json)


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
        ipath = Path(ident)
        if ipath.is_symlink() or not ipath.is_file():
            result["error"] = f"密钥文件不存在或不是普通文件：{ident}"
            return result
        cmd += ["-i", ident, "-o", "IdentitiesOnly=yes"]
    hostkey = "yes" if entry.get("strict_host_key") else "accept-new"
    cmd[4] = f"StrictHostKeyChecking={hostkey}"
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


# ================= startup / logins / notify / token / audit =================
PROTECTED_UNITS = {
    "ssh.service", "sshd.service", "ssh.socket", "sshd.socket",
    "networking.service", "systemd-networkd.service", "systemd-networkd.socket",
    "NetworkManager.service", "network.service",
    "ufw.service", "firewalld.service", "nftables.service", "iptables.service",
    "systemd-journald.service", "systemd-journald.socket",
    "dbus.service", "dbus.socket", "systemd-logind.service",
    "systemd-udevd.service", "systemd-udevd-kernel.socket",
    "systemd-resolved.service", "systemd-timesyncd.service",
    "cron.service", "crond.service", "rsyslog.service",
    "getty@tty1.service", "serial-getty@ttyS0.service",
    "tuxmend-web.service", "tuxmend-doctor.service", "tuxmend-doctor.timer",
}
OPTIONAL_UNITS = {
    "bluetooth.service": "服务器通常用不到蓝牙",
    "cups.service": "服务器通常用不到打印",
    "cups-browsed.service": "打印发现服务，服务器通常可关",
    "avahi-daemon.service": "局域网服务发现，公网机器通常可关",
    "ModemManager.service": "服务器通常没有调制解调器",
    "whoopsie.service": "Ubuntu 错误上报，可按需关闭",
    "apport.service": "崩溃收集，可按需关闭",
    "snapd.service": "不用 snap 包的话可考虑关闭",
    "unattended-upgrades.service": "建议保留，除非你有别的自动更新方案",
}
_UNIT_RE = re.compile(r"^[A-Za-z0-9:_.@\\-]+$")
_BRUTE_THRESHOLD = 8
_LOGIN_FAIL_RE = re.compile(
    r"(?:Failed password|Invalid user|authentication failure).*?(?:from|rhost=)\s*([0-9a-fA-F:.]+)",
    re.I)
_LOGIN_OK_RE = re.compile(
    r"Accepted (?:password|publickey|keyboard-interactive/\w+) for \S+ from ([0-9a-fA-F:.]+)",
    re.I)


def _tuxmend_home_dir():
    if os.geteuid() == 0:
        return Path("/var/lib/tuxmend")
    return Path.home() / ".config" / "tuxmend"


def web_token_path():
    return _tuxmend_home_dir() / "web.token"


def load_or_create_web_token(explicit=None, path=None):
    """读取或生成面板 token。explicit 优先；否则用 0600 文件，绝不写进 unit/命令行。"""
    if explicit:
        return str(explicit), False, None
    p = Path(path) if path else web_token_path()
    if p.is_symlink():
        raise OSError(f"{p} 是符号链接，拒绝读取 token")
    if p.is_file():
        token = p.read_text(encoding="utf-8").strip()
        if token:
            try:
                os.chmod(p, 0o600)
            except OSError:
                pass
            return token, False, str(p)
    token = secrets.token_urlsafe(32)
    p.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(p.parent, 0o700)
    except OSError:
        pass
    _atomic_write(p, token + "\n", mode=0o600)
    return token, True, str(p)


def show_web_token(path=None):
    p = Path(path) if path else web_token_path()
    if p.is_symlink() or not p.is_file():
        return None, f"还没有 token 文件：{p}。先跑一次 tuxmend web 会自动生成。"
    token = p.read_text(encoding="utf-8").strip()
    if not token:
        return None, f"token 文件是空的：{p}"
    return token, str(p)


def audit_log_path():
    return _tuxmend_home_dir() / "web-audit.jsonl"


def append_audit_log(action, mode, ok, summary, path=None):
    """记录面板写操作。不写 token、webhook 密钥等敏感值。"""
    p = Path(path) if path else audit_log_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    rec = {
        "time": time.strftime("%Y-%m-%d %H:%M:%S"),
        "action": str(action),
        "mode": str(mode),
        "ok": bool(ok),
        "summary": str(summary)[:500],
    }
    line = json.dumps(rec, ensure_ascii=False) + "\n"
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(str(p), flags, 0o600)
    try:
        os.write(fd, line.encode("utf-8"))
    finally:
        os.close(fd)
    try:
        os.chmod(p, 0o600)
    except OSError:
        pass
    return rec


def read_audit_log(limit=30, path=None):
    p = Path(path) if path else audit_log_path()
    if not p.is_file() or p.is_symlink():
        return []
    try:
        lines = p.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return []
    out = []
    for line in lines[-max(1, int(limit)):]:
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if isinstance(rec, dict):
            out.append(rec)
    return out


def _normalize_unit(name):
    raw = str(name or "").strip()
    if raw.endswith(".timer"):
        unit = raw
    elif raw.endswith(".service"):
        unit = raw
    else:
        unit = raw + ".service"
    if not _UNIT_RE.fullmatch(unit) or unit.startswith("-"):
        raise ValueError(f"单元名不合法：{name!r}")
    return unit


def _unit_protected(unit):
    base = unit.split("/")[-1]
    if base in PROTECTED_UNITS:
        return True
    stem = base.split(".")[0].split("@")[0]
    return stem in {"ssh", "sshd", "networking", "systemd-networkd",
                    "NetworkManager", "ufw", "firewalld", "systemd-journald",
                    "dbus", "systemd-logind", "systemd-udevd"}


_ENABLE_DENY_STEMS = {
    "debug-shell", "emergency", "rescue", "halt", "poweroff", "reboot", "kexec",
    "shutdown", "exit", "soft-reboot", "ctrl-alt-del", "runlevel0", "runlevel1",
    "runlevel6", "systemd-halt", "systemd-poweroff", "systemd-reboot",
    "systemd-kexec", "systemd-exit", "systemd-soft-reboot", "systemd-shutdown",
    "systemd-suspend", "systemd-hibernate", "systemd-hybrid-sleep",
    "systemd-suspend-then-hibernate",
}


def _unit_enable_denied(unit):
    stem = Path(unit).name.rsplit(".", 1)[0].split("@", 1)[0]
    return stem in _ENABLE_DENY_STEMS


def _startup_enable_unit(unit):
    """检查提交名、systemd 的规范名/别名和实际单元文件，用规范名执行。"""
    if _unit_enable_denied(unit):
        raise ValueError(f"{unit} 是危险单元，拒绝启用")
    code, out, err = run(["systemctl", "show", "--no-pager",
                          "--property=Id,Names,LoadState,FragmentPath,Triggers,Requires,Wants",
                          unit])
    props = dict(line.split("=", 1) for line in out.splitlines() if "=" in line)
    canonical = props.get("Id", "")
    if (code or props.get("LoadState") != "loaded" or not canonical
            or _normalize_unit(canonical) != canonical
            or canonical.rsplit(".", 1)[-1] != unit.rsplit(".", 1)[-1]):
        raise ValueError(f"无法确认 {unit} 的 systemd 身份，拒绝启用：{err[:150]}")
    identities = [canonical, props.get("FragmentPath", "")]
    for key in ("Names", "Triggers", "Requires", "Wants"):
        identities.extend(props.get(key, "").split())
    for name in identities:
        if name and _unit_enable_denied(name):
            raise ValueError(f"{unit} 关联危险单元 {name}，拒绝启用")
    return canonical


def startup_report():
    """列出 enabled 服务并分类。非 systemd 时优雅降级。"""
    if not _systemd_running():
        return {"systemd": False, "units": [],
                "note": "这台机器没跑 systemd（容器/WSL？），无法列出开机自启服务"}
    code, out, err = run(["systemctl", "list-unit-files", "--type=service",
                          "--state=enabled", "--no-legend", "--no-pager"], timeout=30)
    if code != 0:
        return {"systemd": True, "units": [],
                "note": f"读不到 enabled 服务：{(err or out)[:200]}"}
    units = []
    for line in out.splitlines():
        parts = line.split()
        if not parts:
            continue
        name = parts[0]
        if not name.endswith(".service"):
            continue
        if _unit_protected(name):
            klass, advice = "protected", "核心服务，禁止禁用"
        elif name in OPTIONAL_UNITS:
            klass = "optional"
            advice = OPTIONAL_UNITS[name]
        else:
            klass, advice = "keep", "未见明显问题，不确定就先留着"
        units.append({"unit": name, "class": klass, "advice": advice,
                      "enabled": True})
    units.sort(key=lambda x: ({"protected": 0, "optional": 1, "keep": 2}[x["class"]],
                              x["unit"]))
    return {"systemd": True, "units": units,
            "note": "只给建议。禁用前确认不是你正在用的业务服务。"}


def do_startup(action="status", unit=None, apply=False):
    result = {"action": action, "applied": False, "plan": [], "results": [],
              "error": None, "report": startup_report()}
    if action in (None, "status", "list"):
        return result
    if action not in ("disable", "enable"):
        result["error"] = f"未知动作：{action}，用 status / disable / enable"
        return result
    try:
        unit = _normalize_unit(unit)
    except ValueError as e:
        result["error"] = str(e)
        return result
    if action == "disable" and _unit_protected(unit):
        result["error"] = f"{unit} 是核心服务，禁止禁用，防锁死或把网络/日志打挂"
        return result
    if not _systemd_running():
        result["error"] = "这台机器没跑 systemd，无法开关自启服务"
        return result
    if action == "enable":
        try:
            unit = _startup_enable_unit(unit)
        except ValueError as e:
            result["error"] = str(e)
            return result
    verb = "disable" if action == "disable" else "enable"
    result["plan"] = [f"systemctl {verb} --now {unit}"]
    if not apply:
        result["hint"] = f"dry-run，未执行。确认后：sudo tuxmend startup {action} {unit} --apply"
        return result
    if os.geteuid() != 0:
        result["error"] = f"需要 root：sudo tuxmend startup {action} {unit} --apply"
        return result
    code, out, err = run(["systemctl", verb, "--now", unit], timeout=60)
    result["results"].append({"cmd": f"systemctl {verb} --now {unit}",
                              "code": code, "output": (out or err)[-300:]})
    result["applied"] = code == 0
    if code != 0:
        result["error"] = f"{verb} {unit} 失败：{(out or err)[-200:]}"
    result["report"] = startup_report()
    return result


def print_startup(r):
    report = r.get("report") or {}
    print(report.get("note") or "")
    labels = {"protected": "核心保护", "optional": "可考虑禁用", "keep": "建议保留"}
    for u in report.get("units") or []:
        print(f"[{labels.get(u['class'], u['class'])}] {u['unit']}  {u['advice']}")
    for line in r.get("plan") or []:
        print(f"计划：{line}")
    if r.get("error"):
        print(r["error"])
    elif r.get("hint"):
        print(r["hint"])
    for res in r.get("results") or []:
        print(f"$ {res['cmd']}  exit={res['code']} {res['output']}")


def _read_text_tail(path, max_bytes=512000):
    p = Path(path)
    try:
        data = p.read_bytes()
    except OSError:
        return ""
    if len(data) > max_bytes:
        data = data[-max_bytes:]
    return data.decode("utf-8", "ignore")


def _parse_login_blob(text, failed, success):
    for line in (text or "").splitlines():
        m = _LOGIN_FAIL_RE.search(line)
        if m:
            ip = m.group(1)
            failed[ip] = failed.get(ip, 0) + 1
            continue
        m = _LOGIN_OK_RE.search(line)
        if m:
            success.add(m.group(1))


def _parse_last_output(text, success):
    for line in (text or "").splitlines():
        if not line.strip() or line.startswith(("reboot", "wtmp", "btmp")):
            continue
        parts = line.split()
        for tok in parts:
            if _is_ip(tok) and not ipaddress.ip_address(tok).is_loopback:
                success.add(tok)
                break


def _login_source_status(path):
    p = Path(path)
    if not p.exists():
        return "missing"
    try:
        p.open("rb").close()
        return "ok"
    except PermissionError:
        return "denied"
    except OSError:
        return "denied"


def logins_report():
    """只读汇总近期成功登录 IP、新出现 IP、SSH 失败高频来源。"""
    failed, success = {}, set()
    sources = []
    denied = []
    if which("journalctl"):
        code, out, err = run(["journalctl", "-u", "ssh", "-u", "sshd",
                              "--since", "-7d", "--no-pager", "-q"], timeout=20)
        blob = (out or "") + "\n" + (err or "")
        if out:
            _parse_login_blob(out, failed, success)
            sources.append("journalctl")
        elif code != 0 and ("permission" in blob.lower() or "denied" in blob.lower()
                            or "not permitted" in blob.lower()):
            denied.append("journalctl")
    for path in ("/var/log/auth.log", "/var/log/secure"):
        status = _login_source_status(path)
        if status == "denied":
            denied.append(path)
            continue
        text = _read_text_tail(path)
        if text:
            _parse_login_blob(text, failed, success)
            sources.append(path)
    if which("last"):
        _, out, _ = run(["last", "-i", "-n", "80"], timeout=10)
        if out:
            _parse_last_output(out, success)
            sources.append("last")
    bruteforce = [{"ip": ip, "count": n}
                  for ip, n in sorted(failed.items(), key=lambda x: (-x[1], x[0]))
                  if n >= _BRUTE_THRESHOLD]
    success_ips = sorted(success)
    # 没有历史基线时，把“成功登录但不在常见内网”的公网 IP 标成需核对；
    # 同时把失败次数很高、却从未成功登录过的 IP 视为异常来源。
    new_ips = [ip for ip in success_ips
               if _is_ip(ip) and ipaddress.ip_address(ip).is_global]
    note = None
    unreadable = not sources
    if unreadable:
        note = "无权读取或无登录日志"
    return {
        "sources": sources,
        "success_ips": success_ips,
        "new_ips": new_ips,
        "failed_by_ip": failed,
        "failed_total": None if unreadable else sum(failed.values()),
        "bruteforce": bruteforce,
        "note": note,
        "unreadable": unreadable,
        "denied": denied,
    }


def print_logins(r):
    if r.get("unreadable") or (r.get("note") and not r.get("sources")):
        print(r.get("note") or "无权读取或无登录日志")
        return
    if r.get("note"):
        print(r["note"])
    print("成功登录 IP：" + (", ".join(r.get("success_ips") or []) or "无"))
    if r.get("new_ips"):
        print("需核对的公网成功登录 IP：" + ", ".join(r["new_ips"]))
    print(f"SSH 失败合计 {r.get('failed_total') or 0} 次")
    if r.get("bruteforce"):
        print("暴破嫌疑：")
        for item in r["bruteforce"]:
            print(f"  {item['ip']}  {item['count']} 次")
    else:
        print("未发现达到阈值的暴破来源")
    if r.get("sources"):
        print("数据来源：" + ", ".join(r["sources"]))


def notify_config_path(path=None):
    return Path(path).expanduser() if path else Path.home() / ".config" / "tuxmend" / "notify.json"


def _notify_https_url(url):
    raw = str(url or "").strip()
    parsed = urllib.parse.urlsplit(raw)
    if parsed.scheme != "https" or not parsed.netloc or parsed.username or parsed.password:
        raise ValueError(f"通知地址必须是不含账号密码的 https URL：{url!r}")
    return raw


def notify_load(path=None):
    p = notify_config_path(path)
    if not p.exists():
        return {}
    if p.is_symlink():
        raise ValueError(f"{p} 是符号链接，拒绝读取通知配置")
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise ValueError(f"通知配置读不了：{p}（{e}）") from e
    if not isinstance(data, dict):
        raise ValueError("通知配置必须是 JSON 对象")
    return data


def notify_save(cfg, path=None):
    p = notify_config_path(path)
    clean = {}
    if cfg.get("webhook"):
        clean["webhook"] = _notify_https_url(cfg["webhook"])
    if cfg.get("wecom_webhook"):
        clean["wecom_webhook"] = _notify_https_url(cfg["wecom_webhook"])
    if cfg.get("telegram_bot_token"):
        token = str(cfg["telegram_bot_token"]).strip()
        if not re.fullmatch(r"[0-9]+:[A-Za-z0-9_-]+", token):
            raise ValueError("Telegram bot token 格式不对")
        clean["telegram_bot_token"] = token
    if cfg.get("telegram_chat_id"):
        chat = str(cfg["telegram_chat_id"]).strip()
        if not re.fullmatch(r"-?[0-9]+", chat):
            raise ValueError("Telegram chat_id 必须是数字")
        clean["telegram_chat_id"] = chat
    p.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(p.parent, 0o700)
    except OSError:
        pass
    _atomic_write(p, json.dumps(clean, ensure_ascii=False, indent=2) + "\n", mode=0o600)
    return p


def notify_redact(cfg):
    out = {}
    if cfg.get("webhook"):
        out["webhook"] = "已配置"
    if cfg.get("wecom_webhook"):
        out["wecom_webhook"] = "已配置"
    if cfg.get("telegram_bot_token"):
        out["telegram_bot_token"] = "已配置"
    if cfg.get("telegram_chat_id"):
        out["telegram_chat_id"] = str(cfg["telegram_chat_id"])
    return out


def notify_payloads(text, cfg):
    """构造推送目标。返回 [(kind, url, payload_dict), ...]，不含日志用的密钥副本。"""
    body = str(text or "")[:3500]
    out = []
    if cfg.get("webhook"):
        out.append(("webhook", cfg["webhook"],
                    {"source": "tuxmend", "text": body}))
    if cfg.get("wecom_webhook"):
        out.append(("wecom", cfg["wecom_webhook"],
                    {"msgtype": "text", "text": {"content": body}}))
    if cfg.get("telegram_bot_token") and cfg.get("telegram_chat_id"):
        url = ("https://api.telegram.org/bot" + cfg["telegram_bot_token"]
               + "/sendMessage")
        out.append(("telegram", url,
                    {"chat_id": cfg["telegram_chat_id"], "text": body}))
    return out


def notify_send(text, path=None, opener=None):
    cfg = notify_load(path)
    targets = notify_payloads(text, cfg)
    if not targets:
        return {"sent": 0, "results": [], "error": "还没配置通知渠道，先写 ~/.config/tuxmend/notify.json 或跑 notify set"}
    results = []
    for kind, url, payload in targets:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(
            url, data=data, method="POST",
            headers={"Content-Type": "application/json; charset=utf-8"})
        try:
            open_fn = opener or urllib.request.urlopen
            with open_fn(req, timeout=10) as resp:
                code = getattr(resp, "status", 200)
            results.append({"kind": kind, "ok": 200 <= int(code) < 300, "code": int(code)})
        except Exception as e:  # noqa: BLE001
            results.append({"kind": kind, "ok": False, "error": type(e).__name__})
    ok = all(r["ok"] for r in results)
    return {"sent": sum(1 for r in results if r["ok"]), "results": results,
            "error": None if ok else "部分通知发送失败"}


def notify_summary_from_doctor(doc):
    reds = [c for c in (doc.get("checks") or []) if c.get("level") == "red"]
    yellows = [c for c in (doc.get("checks") or []) if c.get("level") == "yellow"]
    lines = [f"tuxmend 体检 {doc.get('score')}/100（{doc.get('grade')}） {doc.get('host') or ''}".strip(),
             doc.get("conclusion") or ""]
    for c in reds[:8]:
        lines.append(f"红 {c.get('name')}：{c.get('detail')}")
    if not reds:
        for c in yellows[:5]:
            lines.append(f"黄 {c.get('name')}：{c.get('detail')}")
    return "\n".join(x for x in lines if x)


def maybe_notify_doctor(doc, force=False, path=None):
    if not force and doc.get("level") != "red" and not any(
            c.get("level") == "red" for c in (doc.get("checks") or [])):
        return None
    try:
        return notify_send(notify_summary_from_doctor(doc), path=path)
    except ValueError as e:
        return {"sent": 0, "results": [], "error": str(e)}


def _restore_tuxmend_swap(state, swap_path=None, fstab=None, apply=False):
    """核对状态和 fstab。写入 fstab 前回滚失败的活动文件须另核对设备号和 inode。"""
    info = {"plan": [], "results": [], "error": None}
    recorded = state.get("swapfile") if isinstance(state.get("swapfile"), dict) else {}
    path = Path(swap_path or recorded.get("path") or SWAP_FILE)
    fstab_path = Path(fstab or "/etc/fstab")
    if not recorded.get("created_by_tuxmend") or recorded.get("path") != str(path):
        return info
    try:
        if fstab_path.is_symlink() or not _swap_identity(path, recorded):
            raise OSError("fstab 或 swapfile 路径异常，拒绝删除")
        text = fstab_path.read_bytes().decode("utf-8") if fstab_path.exists() else ""
        lines = text.splitlines(keepends=True)
        kept = [line for line in lines if not _swap_line(line, path)]
        if lines == kept and not (recorded.get("pending") and "inode" in recorded):
            raise OSError(f"fstab 缺少 {path} 的托管标记，拒绝删除")
        info["plan"] = [f"swapoff {path}", f"从 fstab 去掉 {SWAP_MARKER} 行", f"删除 {path}"]
        if not apply:
            return info
        code, out, err = run(["swapoff", str(path)], timeout=30)
        info["results"].append({"step": f"swapoff {path}", "code": code,
                                "output": (out or err)[-200:]})
        if code:
            info["error"] = f"swapoff 失败，保留 fstab、文件与状态：{(err or out)[-200:]}"
            return info
        if not _swap_identity(path, recorded):
            raise OSError(f"{path} 已被替换，拒绝删除")
        if lines != kept:
            backup_file(str(fstab_path))
            _atomic_write(fstab_path, "".join(kept))
        path.unlink()
        state.pop("swapfile", None)
        info["results"].append({"step": f"删 {path}", "code": 0, "output": "已删除 tuxmend swap"})
    except (OSError, ValueError) as e:
        info["error"] = f"恢复 swap 失败：{e}"
        info["results"].append({"step": f"恢复 {path}", "code": 1, "output": str(e)})
    return info


def do_optimize_restore(apply=False, sysctl_file=None, state_dir=None,
                        journald_file=None, swap_path=None, fstab=None):
    """把 optimize 改过的 sysctl / fstrim / journald / swap 还原。默认 dry-run。"""
    result = {"applied": False, "plan": [], "results": [], "error": None}
    try:
        state = _state_load(state_dir)
    except (ValueError, OSError) as e:
        result["error"] = str(e)
        return result
    originals = state.get("sysctl_originals") or {}
    target = Path(sysctl_file or SYSCTL_FILE)
    jpath = Path(journald_file or JOURNALD_FILE)
    if originals:
        for key, value in sorted(originals.items()):
            if key in OPTIMIZE_SYSCTL and value is not None and \
                    re.fullmatch(r"[A-Za-z0-9_.\s-]+", str(value)):
                result["plan"].append(f"sysctl -w {key}={value}")
    if target.exists():
        result["plan"].append(f"删除 {target}（仅限 tuxmend 管理的文件）")
    if state.get("fstrim_enabled_by_tuxmend") or state.get("fstrim_enable_pending"):
        result["plan"].append("systemctl disable --now fstrim.timer")
    if jpath.exists():
        result["plan"].append(f"删除 {jpath}（仅限 tuxmend 管理的 journald drop-in）")
    for extra in (BBR_MODULES_FILE, NOFILE_LIMITS_FILE, NOFILE_SYSTEMD_FILE):
        if extra.exists():
            result["plan"].append(f"删除 {extra}（仅限 tuxmend 管理的文件）")
    swap_plan = _restore_tuxmend_swap(state, swap_path, fstab, apply=False)
    if swap_plan["error"]:
        result["error"] = swap_plan["error"]
        return result
    result["plan"].extend(swap_plan["plan"])
    if not result["plan"]:
        result["hint"] = "没有可还原的 optimize 记录"
        return result
    if not apply:
        result["hint"] = "dry-run，未执行。确认后：sudo tuxmend optimize --restore --apply"
        return result
    if os.geteuid() != 0:
        result["error"] = "需要 root：sudo tuxmend optimize --restore --apply"
        return result
    for key, value in sorted(originals.items()):
        if key in OPTIMIZE_SYSCTL and value is not None and \
                re.fullmatch(r"[A-Za-z0-9_.\s-]+", str(value)):
            code, out, err = run(["sysctl", "-w", f"{key}={value}"])
            result["results"].append({"step": f"还原 {key}={value}", "code": code,
                                      "output": (out or err)[-200:]})
    if target.exists() and not target.is_symlink():
        try:
            ours = MANAGED_MARKER in target.read_text(errors="ignore")
        except OSError:
            ours = False
        if ours:
            try:
                target.unlink()
                result["results"].append({"step": f"删 {target}", "code": 0, "output": "已删除"})
            except OSError as e:
                result["results"].append({"step": f"删 {target}", "code": 1, "output": str(e)})
        else:
            result["results"].append({"step": f"删 {target}", "code": 1,
                                      "output": "不是 tuxmend 管理的文件，拒绝删除"})
    if (state.get("fstrim_enabled_by_tuxmend") or state.get("fstrim_enable_pending")) \
            and _systemd_running():
        code, out, err = run(["systemctl", "disable", "--now", "fstrim.timer"])
        result["results"].append({"step": "停用 fstrim.timer", "code": code,
                                  "output": (out or err)[-200:]})
    if jpath.exists() and not jpath.is_symlink():
        try:
            ours = MANAGED_MARKER in jpath.read_text(errors="ignore")
        except OSError:
            ours = False
        if ours:
            try:
                jpath.unlink()
                result["results"].append({"step": f"删 {jpath}", "code": 0, "output": "已删除"})
                if _systemd_running():
                    run(["systemctl", "restart", "systemd-journald"], timeout=30)
            except OSError as e:
                result["results"].append({"step": f"删 {jpath}", "code": 1, "output": str(e)})
        else:
            result["results"].append({"step": f"删 {jpath}", "code": 1,
                                      "output": "不是 tuxmend 管理的文件，拒绝删除"})
    for extra in (BBR_MODULES_FILE, NOFILE_LIMITS_FILE, NOFILE_SYSTEMD_FILE):
        if extra.exists() and not extra.is_symlink():
            try:
                ours = MANAGED_MARKER in extra.read_text(errors="ignore")
            except OSError:
                ours = False
            if ours:
                try:
                    extra.unlink()
                    result["results"].append({"step": f"删 {extra}", "code": 0,
                                              "output": "已删除"})
                except OSError as e:
                    result["results"].append({"step": f"删 {extra}", "code": 1,
                                              "output": str(e)})
            else:
                result["results"].append({"step": f"删 {extra}", "code": 1,
                                          "output": "不是 tuxmend 管理的文件，拒绝删除"})
    swap_done = _restore_tuxmend_swap(state, swap_path, fstab, apply=True)
    result["results"].extend(swap_done["results"])
    if swap_done["error"]:
        result["error"] = swap_done["error"]
        return result
    try:
        _state_save(state, state_dir)
    except OSError as e:
        result["error"] = f"保存状态失败：{e}"
        return result
    failed = [x for x in result["results"] if x["code"] != 0]
    result["applied"] = not failed
    if failed:
        result["error"] = "部分还原失败，看 results"
    return result


# ================= tz / hostname：时区、NTP、主机名 =================
COMMON_TIMEZONES = (
    "Asia/Shanghai", "Asia/Tokyo", "Asia/Hong_Kong", "Asia/Singapore",
    "Asia/Seoul", "Asia/Taipei", "UTC", "America/Los_Angeles",
    "America/New_York", "Europe/London", "Europe/Berlin", "Australia/Sydney",
)
_TZ_RE = re.compile(r"^[A-Za-z0-9_+\-]+(?:/[A-Za-z0-9_+\-]+)+$|^UTC$|^GMT$")
_HOSTNAME_LABEL = r"(?!-)[A-Za-z0-9-]{1,63}(?<!-)"
_HOSTNAME_RE = re.compile(rf"^{_HOSTNAME_LABEL}(?:\.{_HOSTNAME_LABEL})*$")


def validate_timezone(name):
    """校验时区名，拒绝路径穿越和 shell 注入。合法则返回规范化名字。"""
    raw = str(name or "").strip()
    if (not raw or len(raw) > 64 or raw.startswith(("-", "/", "."))
            or ".." in raw or not _TZ_RE.fullmatch(raw)):
        raise ValueError(f"时区名不合法：{name!r}，例如 Asia/Shanghai 或 UTC")
    zone_path = Path("/usr/share/zoneinfo") / raw
    try:
        from zoneinfo import ZoneInfo
        ZoneInfo(raw)
        return raw
    except Exception:
        pass
    if zone_path.is_file() and not zone_path.is_symlink():
        return raw
    if raw in ("UTC", "GMT"):
        return raw
    raise ValueError(f"不是系统认识的时区：{raw}")


def validate_hostname(name):
    """RFC 1123 主机名：字母数字和连字符，标签不以连字符开头/结尾。"""
    raw = str(name or "").strip()
    if (not raw or len(raw) > 253 or raw.startswith("-") or raw.endswith("-")
            or ".." in raw or not _HOSTNAME_RE.fullmatch(raw)):
        raise ValueError(f"主机名不合法：{name!r}，需符合 RFC 1123，如 web-01.example.com")
    if any(c in raw for c in " \t\n\r;|&$`\\\"'<>"):
        raise ValueError(f"主机名含非法字符：{name!r}")
    return raw


def settings_report():
    """只读：当前时区、NTP、主机名。"""
    tz = None
    ntp = None
    synced = None
    if which("timedatectl"):
        _, out, _ = run(["timedatectl", "show", "-p", "Timezone",
                         "-p", "NTP", "-p", "NTPSynchronized"], timeout=10)
        props = dict(line.split("=", 1) for line in out.splitlines() if "=" in line)
        tz = props.get("Timezone")
        ntp = props.get("NTP")
        synced = props.get("NTPSynchronized")
    if not tz:
        try:
            tz = Path("/etc/timezone").read_text(encoding="utf-8").strip()
        except OSError:
            tz = time.tzname[0] if time.tzname else None
    host = platform.node()
    if which("hostnamectl"):
        _, out, _ = run(["hostnamectl", "--static"], timeout=5)
        if out:
            host = out.splitlines()[0].strip() or host
    systemd_ok = bool(_systemd_running())
    ntp_available = bool(systemd_ok and which("timedatectl") and ntp is not None)
    return {
        "timezone": tz, "ntp": ntp, "ntp_synchronized": synced,
        "hostname": host, "timezones": list(COMMON_TIMEZONES),
        "systemd": systemd_ok, "ntp_available": ntp_available,
    }


def do_timezone(zone=None, apply=False):
    current = settings_report()
    result = {"applied": False, "current": current, "plan": [], "results": [],
              "error": None, "refused": False}
    if not zone:
        return result
    try:
        zone = validate_timezone(zone)
    except ValueError as e:
        result.update(refused=True, error=str(e))
        return result
    result["plan"] = [f"timedatectl set-timezone {zone}"]
    result["target"] = zone
    if not _systemd_running():
        result["plan"].append("当前环境未运行 systemd，timedatectl 不可用，无法改时区")
        result["unsupported"] = True
    if not apply:
        result["hint"] = f"dry-run，未执行。确认后：sudo tuxmend tz set {zone} --apply"
        if result.get("unsupported"):
            result["hint"] = "当前环境未运行 systemd，无法通过 timedatectl 改时区"
        return result
    if os.geteuid() != 0:
        result.update(refused=True, error="需要 root：sudo tuxmend tz set <时区> --apply")
        return result
    if not which("timedatectl"):
        result.update(refused=True, error="没有 timedatectl，无法安全改时区")
        return result
    code, out, err = run(["timedatectl", "set-timezone", zone], timeout=15)
    result["results"].append({"cmd": f"timedatectl set-timezone {zone}",
                              "code": code, "output": (out or err)[-200:]})
    result["applied"] = code == 0
    if code != 0:
        result["error"] = (out or err or "改时区失败")[-200:]
    result["current"] = settings_report()
    return result


def do_ntp(enable=True, apply=False):
    current = settings_report()
    flag = "true" if enable else "false"
    result = {"applied": False, "current": current, "enable": bool(enable),
              "plan": [f"timedatectl set-ntp {flag}"], "results": [],
              "error": None, "refused": False}
    if not _systemd_running():
        result["plan"].append("当前环境未运行 systemd，timedatectl 不可用，无法开关 NTP")
        result["unsupported"] = True
    if not apply:
        result["hint"] = ("dry-run，未执行。确认后：sudo tuxmend tz ntp "
                          + ("on" if enable else "off") + " --apply")
        if result.get("unsupported"):
            result["hint"] = "当前环境未运行 systemd，无法通过 timedatectl 开关 NTP"
        return result
    if os.geteuid() != 0:
        result.update(refused=True, error="需要 root：sudo tuxmend tz ntp on --apply")
        return result
    if not which("timedatectl"):
        result.update(refused=True, error="没有 timedatectl，无法开关 NTP")
        return result
    code, out, err = run(["timedatectl", "set-ntp", flag], timeout=15)
    result["results"].append({"cmd": f"timedatectl set-ntp {flag}",
                              "code": code, "output": (out or err)[-200:]})
    result["applied"] = code == 0
    if code != 0:
        result["error"] = (out or err or "开关 NTP 失败")[-200:]
    result["current"] = settings_report()
    return result


def do_hostname(name=None, apply=False):
    current = settings_report()
    result = {"applied": False, "current": current, "plan": [], "results": [],
              "error": None, "refused": False}
    if not name:
        return result
    try:
        name = validate_hostname(name)
    except ValueError as e:
        result.update(refused=True, error=str(e))
        return result
    if _systemd_running() and which("hostnamectl"):
        result["plan"] = [f"hostnamectl set-hostname {name}"]
    elif which("hostname"):
        result["plan"] = [f"hostname {name}"]
        result["plan"].append("当前环境未运行 systemd，改用 hostname 命令")
    else:
        result["plan"] = ["当前环境没有 hostnamectl/hostname，无法改主机名"]
        result["unsupported"] = True
    result["target"] = name
    if not apply:
        result["hint"] = f"dry-run，未执行。确认后：sudo tuxmend hostname set {name} --apply"
        if result.get("unsupported"):
            result["hint"] = "当前环境无法改主机名"
        return result
    if os.geteuid() != 0:
        result.update(refused=True, error="需要 root：sudo tuxmend hostname set <名字> --apply")
        return result
    if which("hostnamectl") and _systemd_running():
        code, out, err = run(["hostnamectl", "set-hostname", name], timeout=15)
        cmd = f"hostnamectl set-hostname {name}"
    elif which("hostname"):
        code, out, err = run(["hostname", name], timeout=10)
        cmd = f"hostname {name}"
    else:
        result.update(refused=True, error="没有 hostnamectl/hostname，无法改主机名")
        return result
    result["results"].append({"cmd": cmd, "code": code, "output": (out or err)[-200:]})
    result["applied"] = code == 0
    if code != 0:
        result["error"] = (out or err or "改主机名失败")[-200:]
    result["current"] = settings_report()
    return result


def print_settings(r, kind="tz"):
    cur = r.get("current") or settings_report()
    print(f"时区 {cur.get('timezone') or '未知'}  NTP {cur.get('ntp') or '未知'}"
          f"  同步 {cur.get('ntp_synchronized') or '未知'}  主机名 {cur.get('hostname')}")
    for line in r.get("plan") or []:
        print(f"计划：{line}")
    if r.get("error"):
        print(r["error"])
    elif r.get("hint"):
        print(r["hint"])
    for res in r.get("results") or []:
        print(f"$ {res['cmd']}  exit={res['code']}")


# ================= mirror：测速换源 =================
MIRROR_NAMES = ("official", "tuna", "ustc", "aliyun", "tencent")
_APT_MIRROR_HOSTS = {
    "mirrors.tuna.tsinghua.edu.cn", "mirrors.ustc.edu.cn",
    "mirrors.aliyun.com", "mirrors.cloud.tencent.com", "mirrors.tencent.com",
}
_YUM_MAIN_FILES = re.compile(
    r"^(rocky|almalinux|centos|redhat|Rocky|CentOS|AlmaLinux).*\.repo$", re.I)
_YUM_SKIP_FILES = re.compile(
    r"(docker|nginx|nodesource|epel|grafana|mysql|mongodb|kubernetes|nvidia)", re.I)

MIRROR_APT_BASE = {
    "ubuntu": {
        "official": "http://archive.ubuntu.com/ubuntu",
        "tuna": "https://mirrors.tuna.tsinghua.edu.cn/ubuntu",
        "ustc": "https://mirrors.ustc.edu.cn/ubuntu",
        "aliyun": "https://mirrors.aliyun.com/ubuntu",
        "tencent": "https://mirrors.cloud.tencent.com/ubuntu",
    },
    "debian": {
        "official": "http://deb.debian.org/debian",
        "tuna": "https://mirrors.tuna.tsinghua.edu.cn/debian",
        "ustc": "https://mirrors.ustc.edu.cn/debian",
        "aliyun": "https://mirrors.aliyun.com/debian",
        "tencent": "https://mirrors.cloud.tencent.com/debian",
    },
}
MIRROR_YUM_BASE = {
    "rocky": {
        "official": "https://dl.rockylinux.org/pub/rocky",
        "tuna": "https://mirrors.tuna.tsinghua.edu.cn/rocky",
        "ustc": "https://mirrors.ustc.edu.cn/rocky",
        "aliyun": "https://mirrors.aliyun.com/rockylinux",
        "tencent": "https://mirrors.cloud.tencent.com/rocky",
    },
    "almalinux": {
        "official": "https://repo.almalinux.org/almalinux",
        "tuna": "https://mirrors.tuna.tsinghua.edu.cn/almalinux",
        "ustc": "https://mirrors.ustc.edu.cn/almalinux",
        "aliyun": "https://mirrors.aliyun.com/almalinux",
        "tencent": "https://mirrors.cloud.tencent.com/almalinux",
    },
}


_SUPPORTED_MIRRORS = MIRROR_APT_BASE.keys() | MIRROR_YUM_BASE.keys()


def detect_mirror_family(osr=None):
    ident = (read_os_release() if osr is None else osr).get("ID", "").lower()
    if ident == "alma":
        ident = "almalinux"
    return ident if ident in _SUPPORTED_MIRRORS else None


def _archive_url(uri):
    try:
        url = urllib.parse.urlsplit(uri)
    except ValueError:
        return None
    if (url.scheme not in ("http", "https") or not url.hostname
            or url.netloc.lower() != url.hostname or url.fragment):
        return None
    return url


def _apt_archive(uri):
    url = _archive_url(uri)
    if not url or url.query:
        return None
    archive = url.path[1:-1] if url.path.endswith("/") else url.path[1:]
    if archive not in ("ubuntu", "ubuntu-ports", "debian", "debian-security"):
        return None
    host = url.hostname
    if host in _APT_MIRROR_HOSTS:
        return archive
    if host == "ports.ubuntu.com" and archive == "ubuntu-ports":
        return archive
    if (host in ("archive.ubuntu.com", "security.ubuntu.com") or
            re.fullmatch(r"[a-z]{2}\.archive\.ubuntu\.com", host)) and archive == "ubuntu":
        return archive
    if host in ("deb.debian.org", "cdn-fastly.deb.debian.org", "ftp.debian.org",
                "security.debian.org") and archive in ("debian", "debian-security"):
        return archive
    return None


def is_main_apt_uri(uri):
    return bool(uri and _apt_archive(uri))


def _apt_target_base(uri, family, mirror_name):
    archive = _apt_archive(uri)
    if not archive or archive.split("-")[0] != family:
        return uri
    if archive == "ubuntu-ports" and mirror_name == "official":
        return "http://ports.ubuntu.com/ubuntu-ports"
    base = MIRROR_APT_BASE[family][mirror_name]
    return base.rsplit("/", 1)[0] + "/" + archive


def _apt_uri_mapper(new_base):
    if callable(new_base):
        return new_base
    for family, bases in MIRROR_APT_BASE.items():
        for name, base in bases.items():
            if base == new_base.rstrip("/"):
                return lambda uri: _apt_target_base(uri, family, name)
    raise ValueError("无法识别目标归档")


_SOURCE_LINE = re.compile(r"^[ \t]*(deb(?:-src)?)[ \t]+(?:\[[^\]\r\n]+\][ \t]+)?"
                          r"([^\s#\[]+)[ \t]+([^\r\n]+)")


def parse_sources_list(text):
    rows = []
    for line in (text or "").splitlines():
        m = _SOURCE_LINE.match(line)
        if m:
            rows.append({"raw": line, "kind": m[1], "uri": m[2],
                         "main": is_main_apt_uri(m[2]), "rest": m[3]})
        else:
            kind = "comment" if not line.strip() or line.lstrip().startswith("#") else "other"
            rows.append({"raw": line, "kind": kind, "uri": None, "main": False})
    return rows


def rewrite_sources_list(text, new_base):
    target = _apt_uri_mapper(new_base)
    out, changed = [], 0
    for line in text.splitlines(keepends=True):
        m = _SOURCE_LINE.match(line)
        if m and is_main_apt_uri(m[2]):
            uri = target(m[2])
            changed += uri != m[2]
            line = line[:m.start(2)] + uri + line[m.end(2):]
        out.append(line)
    return "".join(out), changed


def _deb822_tokens(lines):
    """逐个返回 URIs 字段及续行中的 URI 和原始位置，保留分隔符、注释及其他字段。"""
    token = re.compile(r"\S+")
    in_uris = False
    for i, line in enumerate(lines):
        if line.lstrip().startswith("#"):
            continue
        header = line.lower().startswith("uris:")
        if not line.strip() or not line[0].isspace():
            in_uris = header
        if not in_uris:
            continue
        for match in token.finditer(line, len("URIs:") if header else 0):
            if match[0].startswith("#"):
                break
            yield i, match.start(), match.end(), match[0]


def _deb822_uris(stanza_lines):
    return [uri for _, _, _, uri in _deb822_tokens(stanza_lines)]


def rewrite_deb822(text, new_base):
    target = _apt_uri_mapper(new_base)
    lines = text.splitlines(keepends=True)
    changed = 0
    for i, start, end, uri in reversed(list(_deb822_tokens(lines))):
        if is_main_apt_uri(uri):
            replacement = target(uri)
            lines[i] = lines[i][:start] + replacement + lines[i][end:]
            changed += replacement != uri
    return "".join(lines), changed


_YUM_SECTIONS = {"baseos", "appstream", "extras", "crb", "powertools", "highavailability",
                 "resilientstorage", "plus", "devel", "rt", "nfv", "sap", "saphana"}
_YUM_ENTRY = re.compile(r"^\s*(#\s*)?(baseurl|mirrorlist|metalink)\s*=\s*(.*?)\s*$", re.I)
_YUM_SAVED = "# tuxmend original: "


def _yum_suffix(uri, family, section):
    url = _archive_url(uri)
    if not url or url.query:
        return None
    bases = list(MIRROR_YUM_BASE[family].values())
    if family == "rocky":
        bases.extend(["https://dl.rockylinux.org/rocky", "https://dl.rockylinux.org/$contentdir"])
    for base in bases:
        parts = urllib.parse.urlsplit(base)
        if url.hostname != parts.hostname or not url.path.startswith(parts.path + "/"):
            continue
        suffix = url.path[len(parts.path):]
        # 不把 vault、历史归档或同站第三方目录移入当前发行版。
        m = re.fullmatch(r"/(?:\$releasever|\$\{releasever\}|\d+(?:\.\d+)*)/"
                         r"([a-zA-Z]+)/(?:\$basearch|\$\{basearch\}|[a-z0-9_]+)(?:/os)?/?", suffix)
        if m and m[1].lower() == section:
            return suffix
    return None


def _yum_official_list(uri, family, section):
    url = _archive_url(uri)
    host = "mirrors.rockylinux.org" if family == "rocky" else "mirrors.almalinux.org"
    if not url or url.hostname != host:
        return False
    if url.path in ("/mirrorlist", "/metalink"):
        repo = urllib.parse.parse_qs(url.query).get("repo", [])
        return len(repo) == 1 and repo[0].lower() in (
            section, section + "-$releasever", section + "-${releasever}")
    return url.path.lower() == f"/mirrorlist/$releasever/{section}"


def _yum_section(lines, family, name, section):
    active, templates, lists = [], [], []
    for i, line in enumerate(lines):
        m = _YUM_ENTRY.match(line)
        if not m:
            if line.lstrip().startswith(("http:", "https:", "ftp:", "file:")):
                return lines  # 多行 baseurl 无法无损切换
            continue
        if m[2].lower() == "baseurl":
            suffix = _yum_suffix(m[3], family, section)
            if suffix:
                (templates if m[1] else active).append((i, suffix))
            elif not m[1]:
                return lines
        elif not m[1]:
            if not _yum_official_list(m[3], family, section):
                return lines
            lists.append(i)
    choices = active or templates
    if len(choices) != 1 or (not active and not lists) or len(lists) > 1:
        return lines
    index, suffix = choices[0]
    dest = MIRROR_YUM_BASE[family][name] + suffix
    if name == "official" and (not active or _archive_url(_YUM_ENTRY.match(lines[index])[3]).hostname
                                == _archive_url(MIRROR_YUM_BASE[family]["official"]).hostname):
        return lines
    if active and not lists and _YUM_ENTRY.match(lines[index])[3] == dest:
        return lines
    out = lines.copy()
    if name != "official":
        for i in lists:
            out[i] = _YUM_SAVED + lines[i]
    ending = "\r\n" if lines[index].endswith("\r\n") else "\n"
    new = "baseurl=" + dest
    if name != "official":
        new = _YUM_SAVED + lines[index].rstrip("\r\n") + ending + new
    out[index] = new + (ending if lines[index].endswith("\n") else "")
    return out


def _yum_restore(lines, family, section):
    """只恢复能够从原始行完整重建的托管段，避免覆盖后续手工修改。"""
    original = []
    it = iter(lines)
    for line in it:
        if line.startswith(_YUM_SAVED):
            line = line[len(_YUM_SAVED):]
            m = _YUM_ENTRY.match(line)
            if not m:
                return None
            if m[2].lower() == "baseurl":
                generated = next(it, "")
                if not generated.startswith("baseurl="):
                    return None
                if not generated.endswith("\n"):
                    line = line.rstrip("\r\n")
        original.append(line)
    for previous in MIRROR_NAMES[1:]:
        if "".join(_yum_section(original, family, previous, section)) == "".join(lines):
            return original
    return None


def rewrite_yum_repo(text, family, mirror_name):
    if family not in MIRROR_YUM_BASE or mirror_name not in MIRROR_NAMES:
        return text, 0
    blocks = re.split(r"(?m)(?=^[ \t]*\[)", text)
    changed = 0
    for i, block in enumerate(blocks):
        header = re.match(r"^[ \t]*\[([\w-]+)\][ \t]*\r?$", block, re.M)
        if not header or header[1].lower() not in _YUM_SECTIONS:
            continue
        section = header[1].lower()
        lines = block.splitlines(keepends=True)
        managed = any(line.startswith(_YUM_SAVED) for line in lines)
        if managed:
            lines = _yum_restore(lines, family, section)
            if lines is None:
                continue
        lines = _yum_section(lines, family, mirror_name, section)
        blocks[i] = "".join(lines)
        changed += blocks[i] != block
    return "".join(blocks), changed


def _probe_url(url, timeout=5):
    start = time.monotonic()
    req = urllib.request.Request(url, method="GET",
                                 headers={"User-Agent": "tuxmend-mirror-test"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            resp.read(64)
            code = getattr(resp, "status", 200)
        ms = int((time.monotonic() - start) * 1000)
        return {"ok": 200 <= int(code) < 400, "ms": ms, "code": int(code), "url": url}
    except urllib.error.HTTPError as e:
        ms = int((time.monotonic() - start) * 1000)
        return {"ok": False, "ms": ms, "code": int(e.code),
                "error": f"HTTP {e.code}", "url": url}
    except urllib.error.URLError as e:
        ms = int((time.monotonic() - start) * 1000)
        reason = getattr(e, "reason", e)
        text = str(reason)
        if "timed out" in text.lower() or isinstance(reason, TimeoutError):
            err = "超时"
        else:
            err = f"连接失败：{text}"
        return {"ok": False, "ms": ms, "error": err, "url": url}
    except TimeoutError:
        ms = int((time.monotonic() - start) * 1000)
        return {"ok": False, "ms": ms, "error": "超时", "url": url}
    except Exception as e:  # noqa: BLE001
        ms = int((time.monotonic() - start) * 1000)
        return {"ok": False, "ms": ms, "error": f"{type(e).__name__}: {e}", "url": url}


def _mirror_probe_urls(family, name, archives, osr):
    if family in MIRROR_YUM_BASE:
        return [MIRROR_YUM_BASE[family][name] + "/"]
    code = osr.get("VERSION_CODENAME") or ("stable" if family == "debian" else "noble")
    urls = []
    for archive in sorted(archives):
        if archive == "ubuntu-ports":
            base = _apt_target_base("http://ports.ubuntu.com/ubuntu-ports", family, name)
        else:
            base = MIRROR_APT_BASE[family][name].rsplit("/", 1)[0] + "/" + archive
        suite = code + "-security" if archive == "debian-security" else code
        urls.append(f"{base}/dists/{suite}/Release")
    return urls


def _probe_mirror(family, name, archives, timeout, osr):
    urls = _mirror_probe_urls(family, name, archives, osr)
    probes = [_probe_url(url, timeout=timeout) for url in urls]
    failed = [p for p in probes if not p.get("ok")]
    return {"name": name, "ok": not failed, "ms": sum(p.get("ms", 0) for p in probes),
            "url": ", ".join(urls), "probes": probes,
            "error": "；".join(p.get("error") or "探测失败" for p in failed)}


def _source_uris(path, text):
    if path.name.endswith(".sources"):
        return _deb822_uris(text.splitlines())
    return [r["uri"] for r in parse_sources_list(text) if r["main"]]


def mirror_test(timeout=5, family=None):
    family = family or detect_mirror_family()
    if family not in _SUPPORTED_MIRRORS:
        return {"family": family, "results": [], "recommended": None,
                "refused": True, "error": "当前发行版暂不支持自动换源"}
    archives = set()
    osr = read_os_release()
    if family in MIRROR_APT_BASE:
        for _, path in _mirror_target_files(family):
            if path.is_symlink():
                continue
            try:
                uris = _source_uris(path, path.read_text(encoding="utf-8"))
            except (OSError, UnicodeError):
                continue
            archives.update(a for a in map(_apt_archive, uris) if a and a.split("-")[0] == family)
        if not archives:
            if family == "debian":
                archives.update(("debian", "debian-security"))
            else:
                archives.add("ubuntu" if platform.machine() in ("x86_64", "i686", "amd64")
                             else "ubuntu-ports")
    results = [_probe_mirror(family, name, archives, timeout, osr) for name in MIRROR_NAMES]
    ok = [r for r in results if r["ok"]]
    recommended = min(ok, key=lambda x: x["ms"])["name"] if ok else None
    return {"family": family, "results": results, "recommended": recommended,
            "error": None if recommended else "所有镜像都测不通，先检查网络"}


def _mirror_target_files(family, sources_list=None, sources_d=None, yum_dir=None):
    files = []
    if family in ("ubuntu", "debian"):
        sl = Path(sources_list or "/etc/apt/sources.list")
        sd = Path(sources_d or "/etc/apt/sources.list.d")
        if sl.exists() or sl.is_symlink():
            files.append(("sources.list", sl))
        for name in ("ubuntu.sources", "debian.sources"):
            p = sd / name
            if p.exists() or p.is_symlink():
                files.append((name, p))
    else:
        yd = Path(yum_dir or "/etc/yum.repos.d")
        if yd.is_dir():
            for p in sorted(yd.glob("*.repo")):
                if _YUM_SKIP_FILES.search(p.name):
                    continue
                if _YUM_MAIN_FILES.match(p.name):
                    files.append((p.name, p))
    return files


def do_mirror_set(name, apply=False, sources_list=None, sources_d=None,
                  yum_dir=None, refresh=True, family=None):
    name = str(name or "").strip().lower()
    result = {"applied": False, "name": name, "plan": [], "results": [],
              "error": None, "refused": False, "rolled_back": False,
              "changed_files": []}
    if name not in MIRROR_NAMES:
        result.update(refused=True, error=f"未知镜像 {name!r}，可选：{', '.join(MIRROR_NAMES)}")
        return result
    family = family or detect_mirror_family()
    result["family"] = family
    if family not in _SUPPORTED_MIRRORS:
        result.update(refused=True, error="当前发行版暂不支持自动换源")
        return result
    archives = set()
    files = _mirror_target_files(family, sources_list, sources_d, yum_dir)
    if not files:
        result.update(refused=True, error="没找到可改的发行版主源文件")
        return result
    planned = []
    for label, path in files:
        if path.is_symlink():
            result.update(refused=True, error=f"{path} 是符号链接，拒绝改写")
            return result
        try:
            text = path.read_bytes().decode("utf-8")
        except (OSError, UnicodeError) as e:
            result.update(refused=True, error=f"读 {path} 失败：{e}")
            return result
        if family in ("ubuntu", "debian"):
            base = MIRROR_APT_BASE[family][name]
            if path.name.endswith(".sources"):
                new, n = rewrite_deb822(text, base)
            else:
                new, n = rewrite_sources_list(text, base)
        else:
            new, n = rewrite_yum_repo(text, family, name)
        planned.append((path, text, new, n))
        result["plan"].append(f"{path}：改 {n} 处主源 -> {name}")
        if family in MIRROR_APT_BASE:
            for uri in _source_uris(path, text):
                archive = _apt_archive(uri)
                if archive and archive.split("-")[0] == family:
                    archives.add(archive)
                    result["plan"].append(f"  {uri} -> {_apt_target_base(uri, family, name)}")
        if n:
            result["changed_files"].append(str(path))
    if not result["changed_files"]:
        # 已是目标镜像时重复执行成功但不写文件；没有可改的模板则明确拒绝。
        alternate = "tuna" if name != "tuna" else "ustc"
        recognized = bool(archives) or (family in MIRROR_YUM_BASE and any(
            rewrite_yum_repo(old, family, alternate)[1] for _, old, _, _ in planned))
        if recognized:
            result.update(unchanged=True, hint="主源已是目标配置，无需改写")
        else:
            result.update(refused=True, error="没有可识别的主归档 URI 或可安全切换的 baseurl")
        return result
    probe = _probe_mirror(family, name, archives, 4, read_os_release())
    result["reachability"] = probe
    if not probe["ok"]:
        result["plan"].append(f"警告：目标镜像当前不可达（{probe['error']}）")
    if not apply:
        result["hint"] = f"dry-run，未执行。确认后：sudo tuxmend mirror set {name} --apply"
        return result
    if os.geteuid() != 0 and sources_list is None and yum_dir is None:
        result.update(refused=True, error=f"需要 root：sudo tuxmend mirror set {name} --apply")
        return result
    backups = []
    try:
        for path, old, new, n in planned:
            if n == 0:
                continue
            bak = backup_file(str(path))
            backups.append((path, old, bak))
            _atomic_write(path, new, mode=0o644)
            result["results"].append({"step": f"写 {path}", "code": 0,
                                      "output": f"备份 {bak}"})
    except OSError as e:
        for path, old, _bak in backups:
            try:
                _atomic_write(path, old, mode=0o644)
            except OSError:
                pass
        result.update(refused=True, rolled_back=True, error=f"写入失败已回滚：{e}")
        return result
    if refresh:
        pm = pkg_manager()
        if pm == "apt-get":
            cmd = ["apt-get", "update"]
        elif pm in ("dnf", "yum"):
            cmd = [pm, "makecache"]
        else:
            cmd = None
        if cmd:
            code, out, err = run(cmd, timeout=300)
            result["results"].append({"step": " ".join(cmd), "code": code,
                                      "output": (out or err)[-400:]})
            if code != 0:
                for path, old, _bak in backups:
                    try:
                        _atomic_write(path, old, mode=0o644)
                    except OSError:
                        pass
                result.update(applied=False, rolled_back=True, refused=True,
                              error="刷新软件源失败，已回滚原配置")
                return result
    result["applied"] = True
    return result


def print_mirror(r):
    rows = r.get("results") or []
    if rows and isinstance(rows[0], dict) and "ms" in rows[0]:
        print(f"发行版家族：{r.get('family')}")
        for item in rows:
            if "name" in item and "ms" in item:
                flag = "通" if item.get("ok") else "不通"
                reason = ""
                if not item.get("ok"):
                    reason = "  " + (item.get("error") or (f"HTTP {item['code']}" if item.get("code") else "未知原因"))
                print(f"  {item['name']:10} {flag}  {item.get('ms')} ms  {item.get('url')}{reason}")
        if r.get("recommended"):
            print(f"推荐：{r['recommended']}（延迟最低且连通）")
        if r.get("error"):
            print(r["error"])
        return
    for line in r.get("plan") or []:
        print(f"计划：{line}")
    if r.get("error"):
        print(r["error"])
    elif r.get("hint"):
        print(r["hint"])
    if r.get("rolled_back"):
        print("已回滚原软件源配置")
    for res in r.get("results") or []:
        if "step" in res:
            print(f"[{res['step']}] exit={res['code']} {res.get('output') or ''}")


# =====================================================================
# web 安全可控操作面板（零依赖，内嵌 HTML/CSS/JS）
# 默认 127.0.0.1 + token；写操作需 Origin/Host + CSRF，且两步确认。
# --readonly 时所有写接口 405，前端隐藏操作按钮。
# SSH 关密码、防火墙重置等防锁死动作只给指引，不在网页执行。
# =====================================================================
import html
import http.server

_WEB_DOCTOR_CACHE_SECONDS = 60
_WEB_ROUTES = (
    "/", "/api/session", "/api/doctor", "/api/monitor", "/api/ports", "/api/audit",
    "/api/clean", "/api/update", "/api/optimize", "/api/startup", "/api/fleet",
    "/api/logins", "/api/audit-log", "/api/notify", "/api/settings", "/api/mirror",
    "/api/ssh/status", "/api/ssh/keys", "/api/security/status",
    "/api/forward", "/api/swap",
)
_WEB_WRITE_ACTIONS = {
    "clean", "clean_docker", "update", "update_all", "optimize", "optimize_restore",
    "startup_disable", "startup_enable", "fleet_check", "fleet_add", "fleet_remove",
    "notify_save", "notify_test", "tz_set", "ntp_on", "hostname_set",
    "mirror_set", "auto_update_on", "auto_update_off", "apt_update",
    "security_fail2ban", "security_net", "security_auto_updates",
    "ssh_harden", "ssh_restore", "ssh_add_key", "ssh_remove_key",
    "forward_set", "swap_create", "swap_remove",
}
_WEB_USER_ACTIONS = {
    "fleet_check", "fleet_add", "fleet_remove", "notify_save", "notify_test",
}
_WEB_CSP = ("default-src 'none'; style-src 'unsafe-inline'; "
            "script-src 'unsafe-inline'; connect-src 'self'; "
            "img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'; "
            "form-action 'none'")
_LOGO_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128" fill="none">\n'
    "  <defs>\n"
    '    <linearGradient id="bgA" x1="16" y1="8" x2="112" y2="120" gradientUnits="userSpaceOnUse">\n'
    '      <stop offset="0%" stop-color="#1E293B"/>\n'
    '      <stop offset="100%" stop-color="#0F172A"/>\n'
    "    </linearGradient>\n"
    '    <linearGradient id="accentA" x1="34" y1="42" x2="96" y2="88" gradientUnits="userSpaceOnUse">\n'
    '      <stop offset="0%" stop-color="#34D399"/>\n'
    '      <stop offset="100%" stop-color="#10B981"/>\n'
    "    </linearGradient>\n"
    "  </defs>\n"
    '  <path d="M64 10L110 26V60C110 89.5 90.5 109.5 64 118C37.5 109.5 18 89.5 18 60V26L64 10Z" fill="url(#bgA)" stroke="#334155" stroke-width="3"/>\n'
    '  <path d="M64 16L104 30V59.5C104 85.5 87 103.5 64 111.5C41 103.5 24 85.5 24 59.5V30L64 16Z" stroke="#475569" stroke-opacity="0.35" stroke-width="1.5"/>\n'
    '  <path d="M40 48L57 63L40 78" stroke="url(#accentA)" stroke-width="8.5" stroke-linecap="round" stroke-linejoin="round"/>\n'
    '  <path d="M64 76L73 84L90 61" stroke="#F8FAFC" stroke-width="7.5" stroke-linecap="round" stroke-linejoin="round"/>\n'
    "</svg>\n"
)
_LOGO_FAVICON_HREF = "data:image/svg+xml," + urllib.parse.quote(_LOGO_SVG, safe="")
_LOGO_HEADER_SVG = _LOGO_SVG.replace(
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128" fill="none">',
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128" width="28" height="28" fill="none" aria-hidden="true">',
    1,
)
_WEB_MAX_BODY = 65536
_WEB_CONFIRM_TTL = 120


def _web_is_loopback(host):
    """host 是否只绑本机回环。认不出的主机名一律按非 loopback 处理。"""
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _web_host_allowed(host, bind):
    # HTTP Host 只允许 localhost、IPv4 或括号包裹的 IPv6，端口为可选十进制。
    match = re.fullmatch(r"(?:localhost|([0-9.]+)|\[([0-9a-f:.]+)\])(?::([0-9]{1,5}))?",
                         host or "", re.ASCII | re.I)
    if not match:
        return False
    ipv4, ipv6, port = match.groups()
    if port and not 1 <= int(port) <= 65535:
        return False
    if not ipv4 and not ipv6:
        return True
    try:
        address = ipaddress.IPv4Address(ipv4) if ipv4 else ipaddress.IPv6Address(ipv6)
        bound = ipaddress.ip_address(bind)
    except ValueError:
        return False
    return bound.is_unspecified or address == bound or address.is_loopback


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
    try:
        return max(0.0, min(100.0, float(value)))
    except (TypeError, ValueError):
        return None


def _web_bar_level(pct, yellow_at, red_at):
    if pct is None:
        return "yellow"
    return "red" if pct >= red_at else "yellow" if pct >= yellow_at else "green"


def _web_run_doctor():
    kwargs = {}
    for func_name, key in (("update_check", "update"), ("dns_check", "dns"),
                           ("disk_report", "disk")):
        fn = globals().get(func_name)
        if callable(fn):
            try:
                kwargs[key] = fn()
            except Exception:  # noqa: BLE001
                kwargs[key] = None
    return doctor(**kwargs)


def _web_doctor_cached(server, refresh=False):
    cache = server.tuxmend_doctor_cache
    if (not refresh and cache["data"] is not None
            and time.monotonic() < cache["expires"]):
        return cache["data"]
    with server.tuxmend_doctor_lock:
        if (not refresh and cache["data"] is not None
                and time.monotonic() < cache["expires"]):
            return cache["data"]
        data = _web_run_doctor()
        cache["data"] = data
        cache["expires"] = time.monotonic() + _WEB_DOCTOR_CACHE_SECONDS
        return data


def _web_safe_actions_for_check(check):
    name = str((check or {}).get("name") or "")
    level = (check or {}).get("level")
    detail = str((check or {}).get("detail") or "")
    systemd_ok = bool(_systemd_running())
    apt_unknown = ("软件源索引为空" in detail or "尚未更新缓存" in detail
                   or "待更新 未知" in detail)
    if name == "系统更新" and level != "green":
        if apt_unknown:
            return "apt_update"
        if "自动安全更新未开启" in detail and "待更新" not in detail.split("；")[0]:
            return "auto_update_on" if systemd_ok else None
        return "update"
    if name == "磁盘" and level != "green":
        return "clean"
    if name == "时间同步" and level != "green":
        if (not systemd_ok) or "未运行 systemd" in detail or "D-Bus" in detail:
            return None
        return "ntp_on"
    if name == "其他安全巡检" and "自动安全更新" in detail:
        return "auto_update_on" if systemd_ok else None
    if name == "fail2ban" and level != "green":
        return "security_fail2ban"
    if name == "自动安全更新" and level != "green":
        return "security_auto_updates"
    if name == "内核网络安全" and level != "green":
        return "security_net"
    if name == "系统优化" and level != "green":
        return "optimize"
    return None


def _fmt_pending_count(value):
    return "未知" if value is None else str(value)


def _plain_preview(title, lines, warning=None):
    text = title + "\n\n" + "\n".join(str(x) for x in lines if x)
    if warning:
        text += "\n\n注意：" + warning
    return text


def _notify_form_save(params):
    current = notify_load()
    merged = dict(current)
    mapping = {
        "webhook": "webhook",
        "wecom_webhook": "wecom_webhook",
        "telegram_bot_token": "telegram_bot_token",
        "telegram_chat_id": "telegram_chat_id",
    }
    for src, dest in mapping.items():
        if src not in params:
            continue
        val = str(params.get(src) or "").strip()
        if not val or val == "已配置":
            continue
        merged[dest] = val
    notify_save(merged)
    return notify_redact(notify_load())


def _web_preview_action(action, params=None):
    params = params or {}
    if action not in _WEB_WRITE_ACTIONS:
        raise ValueError(f"不支持的操作：{action}")
    if action == "clean":
        plan = do_clean(apply=False)
        lines = [f"{p.get('label')} {p.get('path')}" for p in plan.get("plan") or []]
        lines.append("将执行：" + "；".join(plan.get("actions") or []))
        return {"action": action, "title": "一键清理",
                "plan": plan, "needs_root": True,
                "plain": _plain_preview("准备清理缓存和旧日志，不会删你的业务数据。",
                                        lines, plan.get("note")),
                "warning": "不会 autoremove，也不会清 ~/.cache；Docker 需单独确认"}
    if action == "clean_docker":
        plan = do_clean(apply=False, docker=True)
        docker = plan.get("docker") or {}
        lines = [f"悬空镜像 {docker.get('dangling_count') or 0} 个",
                 "将执行 docker builder prune 和 docker image prune",
                 "不删正在使用的容器、镜像和数据卷"]
        return {"action": action, "title": "清理 Docker 无用缓存",
                "plan": plan, "needs_root": True,
                "plain": _plain_preview("只回收 Docker 构建缓存和悬空镜像。", lines),
                "warning": "绝不删除数据卷和正在使用的容器"}
    if action == "update":
        plan = do_update(apply=False)
        check = plan.get("check") or {}
        if check.get("pending_updates") is None or check.get("apt_lists_ready") is False:
            lines = ["未知（软件源索引为空，请先执行 apt update）",
                     "索引刷新前不能判断有多少安全补丁"]
        else:
            lines = [f"待更新 {_fmt_pending_count(check.get('pending_updates'))} 个，"
                     f"其中安全更新 {_fmt_pending_count(check.get('security_updates'))} 个",
                     "待更新包：" + (", ".join((check.get("pending_packages") or [])[:15]) or "无"),
                     "只装安全补丁，不会自动重启机器"]
        return {"action": action, "title": "一键打安全补丁",
                "plan": plan, "needs_root": True,
                "plain": _plain_preview("准备安装安全补丁。", lines, plan.get("hint")),
                "warning": "永不自动重启；安全门不过会拒绝执行"}
    if action == "update_all":
        plan = do_update(apply=False, upgrade_all=True)
        check = plan.get("check") or {}
        if check.get("pending_updates") is None or check.get("apt_lists_ready") is False:
            lines = ["未知（软件源索引为空，请先执行 apt update）",
                     "索引刷新前不能做全部系统更新"]
        else:
            lines = [f"将安装全部待更新包，约 {_fmt_pending_count(check.get('pending_updates'))} 个",
                     "部分服务可能会短暂重启",
                     "机器本身不会被自动重启"]
        return {"action": action, "title": "全部系统更新",
                "plan": plan, "needs_root": True,
                "plain": _plain_preview("这是次级选项：全部系统更新。", lines,
                                        "可能短暂重启服务，请确认业务能接受"),
                "warning": "需显式确认；永不自动重启机器"}
    if action == "optimize":
        only = params.get("only")
        plan = do_optimize(apply=False, only=only)
        lines = []
        for item in (plan.get("report") or {}).get("suggestions") or []:
            lines.append(f"{item.get('name')}：{item.get('current')} → {item.get('recommended')}。{item.get('plain') or item.get('detail')}")
        if not lines:
            lines = ["当前没有需要改的优化项"]
        return {"action": action, "title": "一键加速优化",
                "plan": plan, "needs_root": True,
                "plain": _plain_preview("准备应用可逆优化，改前会记下原值。", lines),
                "warning": "只动可逆项，可一键还原"}
    if action == "optimize_restore":
        plan = do_optimize_restore(apply=False)
        return {"action": action, "title": "还原 optimize 原值",
                "plan": plan, "needs_root": True,
                "plain": _plain_preview("准备把优化项还原成改之前的值。",
                                        plan.get("plan") or ["没有可还原记录"]),
                "warning": "按 state.json 记录还原，不碰其他配置"}
    if action in ("startup_disable", "startup_enable"):
        unit = params.get("unit")
        verb = "disable" if action.endswith("disable") else "enable"
        plan = do_startup(verb, unit, apply=False)
        if plan.get("error"):
            raise ValueError(plan["error"])
        return {"action": action, "title": f"{verb} {unit}",
                "plan": plan, "needs_root": True, "unit": unit,
                "plain": _plain_preview(f"准备 {verb} {unit}", plan.get("plan") or []),
                "warning": "核心服务会被白名单拦截"}
    if action == "fleet_check":
        plan = {"hosts": fleet_list(), "note": "只读 SSH 巡检，不改远程机器"}
        return {"action": action, "title": "立即巡检",
                "plan": plan, "needs_root": False,
                "plain": _plain_preview("准备巡检你登记过的机器。",
                                        [f"{h.get('name')} {h.get('host')}" for h in plan["hosts"]] or ["还没登记机器"]),
                "warning": "只会连接你自己登记的机器"}
    if action == "fleet_add":
        name, host = params.get("name"), params.get("host")
        user, port = params.get("user"), params.get("port") or 22
        ident = params.get("identity_file")
        _fleet_validate(name, host, user, port)
        _fleet_identity_file(ident)
        lines = [f"别名 {name}", f"地址 {host}:{port}", f"用户 {user or '默认'}",
                 f"密钥 {ident or '默认'}"]
        return {"action": action, "title": "新增多机主机",
                "plan": {"name": name, "host": host}, "needs_root": False,
                "plain": _plain_preview("准备把这台机器加入巡检清单。", lines),
                "warning": "只存连接信息，不存密码"}
    if action == "fleet_remove":
        name = params.get("name")
        if not name:
            raise ValueError("删除主机需要 name")
        return {"action": action, "title": f"删除主机 {name}",
                "plan": {"name": name}, "needs_root": False,
                "plain": _plain_preview(f"准备从清单里去掉 {name}。", ["不会改远程机器"]),
                "warning": "只删本机登记，不动对方系统"}
    if action == "notify_save":
        redacted = {k: ("已填写" if params.get(k) else "未改")
                    for k in ("webhook", "wecom_webhook", "telegram_bot_token", "telegram_chat_id")}
        return {"action": action, "title": "保存告警配置",
                "plan": redacted, "needs_root": False,
                "plain": _plain_preview("准备把告警推送配置写到本机。",
                                        [f"{k}：{v}" for k, v in redacted.items()],
                                        "密钥不会在页面上回显"),
                "warning": "写入 ~/.config/tuxmend/notify.json，权限 0600"}
    if action == "notify_test":
        return {"action": action, "title": "发送测试消息",
                "plan": notify_redact(notify_load()), "needs_root": False,
                "plain": _plain_preview("准备按已保存的渠道发一条测试消息。",
                                        ["内容：tuxmend 面板测试消息"]),
                "warning": "不会在日志里写密钥"}
    if action == "tz_set":
        zone = validate_timezone(params.get("timezone"))
        plan = do_timezone(zone, apply=False)
        return {"action": action, "title": f"设置时区 {zone}",
                "plan": plan, "needs_root": True,
                "plain": _plain_preview(f"准备把时区改成 {zone}。", plan.get("plan") or []),
                "warning": "只改系统时区"}
    if action == "ntp_on":
        plan = do_ntp(True, apply=False)
        return {"action": action, "title": "开启 NTP 校时",
                "plan": plan, "needs_root": True,
                "plain": _plain_preview("准备打开网络自动对时。", plan.get("plan") or []),
                "warning": "时间不准会影响证书和日志"}
    if action == "hostname_set":
        name = validate_hostname(params.get("hostname"))
        plan = do_hostname(name, apply=False)
        return {"action": action, "title": f"修改主机名 {name}",
                "plan": plan, "needs_root": True,
                "plain": _plain_preview(f"准备把主机名改成 {name}。", plan.get("plan") or []),
                "warning": "主机名必须符合 RFC 1123"}
    if action == "mirror_set":
        name = str(params.get("name") or "").strip().lower()
        plan = do_mirror_set(name, apply=False)
        return {"action": action, "title": f"切换软件源到 {name}",
                "plan": plan, "needs_root": True,
                "plain": _plain_preview(f"准备把发行版主源换成 {name}。",
                                        plan.get("plan") or [plan.get("error") or ""],
                                        "第三方源不会动；失败会自动回滚"),
                "warning": "只改官方主源，失败自动回滚"}
    if action in ("auto_update_on", "auto_update_off"):
        enable = action.endswith("on")
        plan = do_auto_update(enable, apply=False)
        return {"action": action, "title": "开启自动安全更新" if enable else "关闭自动安全更新",
                "plan": plan, "needs_root": True,
                "plain": _plain_preview(plan.get("hint") or "准备调整自动安全更新。",
                                        plan.get("plan") or []),
                "warning": "不会自动重启机器"}
    if action == "apt_update":
        plan = do_apt_refresh(apply=False)
        return {"action": action, "title": "刷新 APT 软件源索引",
                "plan": plan, "needs_root": True,
                "plain": _plain_preview("准备执行 apt-get update，只刷新索引，不安装软件包。",
                                        plan.get("plan") or [], plan.get("hint")),
                "warning": "索引刷新前不能判断有多少安全补丁"}
    if action == "security_fail2ban":
        plan = security_enable_fail2ban(apply=False)
        return {"action": action, "title": "启用 Fail2ban SSH 防爆破",
                "plan": plan, "needs_root": True,
                "plain": _plain_preview("准备安装并启用 fail2ban，盯住当前 SSH 端口。",
                                        plan.get("plan") or []),
                "warning": "不会改 SSH 端口或密码登录"}
    if action == "security_net":
        plan = security_harden_network(apply=False)
        return {"action": action, "title": "内核网络防攻击",
                "plan": plan, "needs_root": True,
                "plain": _plain_preview("准备写入可还原的内核网络防护 sysctl。",
                                        plan.get("plan") or []),
                "warning": "可用 security net --restore 还原"}
    if action == "security_auto_updates":
        plan = security_enable_auto_updates(apply=False)
        return {"action": action, "title": "开启自动安全补丁",
                "plan": plan, "needs_root": True,
                "plain": _plain_preview("准备打开定期安全更新，不会自动重启。",
                                        plan.get("plan") or []),
                "warning": "永不自动重启机器"}
    if action == "ssh_harden":
        plan = ssh_harden(
            port=params.get("port"),
            password_auth=params.get("password_auth"),
            permit_root_login=params.get("permit_root_login"),
            permit_empty_passwords=params.get("permit_empty_passwords"),
            max_auth_tries=params.get("max_auth_tries"),
            x11_forwarding=params.get("x11_forwarding"),
            open_firewall=params.get("open_firewall"),
            user=params.get("user"), force=bool(params.get("force")),
            apply=False)
        return {"action": action, "title": "SSH 安全加固",
                "plan": plan, "needs_root": True,
                "plain": _plain_preview("准备按防锁死规则加固 SSH。",
                                        (plan.get("plan") or []) + [plan.get("error") or ""],
                                        plan.get("reminder")),
                "warning": plan.get("error") or plan.get("reminder")}
    if action == "ssh_restore":
        plan = ssh_restore(backup_id=params.get("backup"), apply=False)
        return {"action": action, "title": "回滚上次 SSH 配置",
                "plan": plan, "needs_root": True,
                "plain": _plain_preview("准备还原最近一次 SSH 备份。",
                                        plan.get("plan") or [plan.get("error") or ""]),
                "warning": plan.get("reminder")}
    if action == "forward_set":
        plan = do_forward(ipv4=params.get("ipv4"), ipv6=params.get("ipv6"), apply=False)
        return {"action": action, "title": "调整路由转发",
                "plan": plan, "needs_root": True,
                "plain": _plain_preview("准备改 IPv4/IPv6 转发。普通网站不需要打开。",
                                        plan.get("plan") or []),
                "warning": "Docker / WireGuard / Tailscale / 中转节点才常用"}
    if action == "swap_create":
        plan = do_swap("create", size=params.get("size") or "2G", apply=False)
        return {"action": action, "title": "创建/重建 Swap",
                "plan": plan, "needs_root": True,
                "plain": _plain_preview("准备创建 tuxmend 管理的 swapfile。",
                                        plan.get("plan") or [plan.get("error") or ""]),
                "warning": "只动带 tuxmend 标记的 Swap"}
    if action == "swap_remove":
        plan = do_swap("remove", apply=False)
        return {"action": action, "title": "移除 tuxmend Swap",
                "plan": plan, "needs_root": True,
                "plain": _plain_preview("准备移除 tuxmend 创建的 swapfile。",
                                        plan.get("plan") or [plan.get("error") or ""]),
                "warning": "不会删除系统里其他 Swap"}
    raise ValueError(f"不支持的操作：{action}")


def _web_apply_action(action, params=None):
    params = params or {}
    if action == "clean":
        return do_clean(apply=True)
    if action == "clean_docker":
        return do_clean(apply=True, docker=True)
    if action == "update":
        return do_update(apply=True)
    if action == "update_all":
        return do_update(apply=True, upgrade_all=True)
    if action == "optimize":
        return do_optimize(apply=True, only=params.get("only"))
    if action == "optimize_restore":
        return do_optimize_restore(apply=True)
    if action in ("startup_disable", "startup_enable"):
        verb = "disable" if action.endswith("disable") else "enable"
        return do_startup(verb, params.get("unit"), apply=True)
    if action == "fleet_check":
        return fleet_check()
    if action == "fleet_add":
        return {"applied": True, "host": fleet_add(
            params.get("name"), params.get("host"), params.get("user"),
            params.get("port") or 22, params.get("identity_file"))}
    if action == "fleet_remove":
        ok = fleet_remove(params.get("name"))
        return {"applied": ok, "error": None if ok else "没找到这台机器"}
    if action == "notify_save":
        return {"applied": True, "config": _notify_form_save(params)}
    if action == "notify_test":
        return notify_send("tuxmend 面板测试消息")
    if action == "tz_set":
        return do_timezone(params.get("timezone"), apply=True)
    if action == "ntp_on":
        return do_ntp(True, apply=True)
    if action == "hostname_set":
        return do_hostname(params.get("hostname"), apply=True)
    if action == "mirror_set":
        return do_mirror_set(params.get("name"), apply=True)
    if action == "auto_update_on":
        return do_auto_update(True, apply=True)
    if action == "auto_update_off":
        return do_auto_update(False, apply=True)
    if action == "apt_update":
        return do_apt_refresh(apply=True)
    if action == "security_fail2ban":
        return security_enable_fail2ban(apply=True)
    if action == "security_net":
        return security_harden_network(apply=True)
    if action == "security_auto_updates":
        return security_enable_auto_updates(apply=True)
    if action == "ssh_harden":
        return ssh_harden(
            port=params.get("port"),
            password_auth=params.get("password_auth"),
            permit_root_login=params.get("permit_root_login"),
            permit_empty_passwords=params.get("permit_empty_passwords"),
            max_auth_tries=params.get("max_auth_tries"),
            x11_forwarding=params.get("x11_forwarding"),
            open_firewall=params.get("open_firewall"),
            user=params.get("user"), force=bool(params.get("force")),
            apply=True)
    if action == "ssh_restore":
        return ssh_restore(backup_id=params.get("backup"), apply=True)
    if action == "ssh_add_key":
        return ssh_key_add(params.get("pubkey"), user=params.get("user"), apply=True)
    if action == "ssh_remove_key":
        return ssh_key_remove(params.get("selector"), user=params.get("user"),
                              force=bool(params.get("force")), apply=True)
    if action == "forward_set":
        return do_forward(ipv4=params.get("ipv4"), ipv6=params.get("ipv6"), apply=True)
    if action == "swap_create":
        return do_swap("create", size=params.get("size") or "2G", apply=True)
    if action == "swap_remove":
        return do_swap("remove", apply=True)
    raise ValueError(f"不支持的操作：{action}")


_WEB_CSS = """
:root{--bg:#f4f6f8;--card:#fff;--text:#1c2733;--muted:#5b6b7a;--line:#dde4ea;--btn:#1c2733;--btntext:#fff}
@media (prefers-color-scheme:dark){
:root{--bg:#12161c;--card:#1b2129;--text:#e8eef4;--muted:#9aabba;--line:#2b3540;--btn:#e8eef4;--btntext:#12161c}
}
*{box-sizing:border-box}
body{margin:0;font-family:system-ui,-apple-system,"PingFang SC","Microsoft YaHei",sans-serif;background:var(--bg);color:var(--text)}
.wrap{max-width:1040px;margin:0 auto;padding:20px 16px 40px}
h1{font-size:22px;margin:0 0 4px;display:flex;align-items:center;gap:10px}
h1 svg{flex:none;display:block}
.sub,.muted{color:var(--muted);font-size:13px}
.tabs{display:flex;flex-wrap:wrap;gap:8px;margin:16px 0}
.tabs button,.btn{background:var(--btn);color:var(--btntext);border:none;border-radius:8px;padding:8px 12px;font-size:13px;cursor:pointer}
.tabs button.ghost,.btn.ghost{background:transparent;color:var(--text);border:1px solid var(--line)}
.tabs button.active{background:var(--btn);color:var(--btntext);border-color:var(--btn)}
.subcard{border:1px solid var(--line);border-radius:10px;padding:14px;margin:12px 0;background:var(--bg)}
.counts{display:flex;gap:14px;margin:8px 0;font-size:14px}
.skip{margin-left:8px}
li.skipped{opacity:.65}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:16px;margin-bottom:14px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:14px}
.score{font-size:48px;font-weight:700;line-height:1}
.green{color:#1a9e4b}.yellow{color:#d99400}.red{color:#d92d20}
ul.checks{list-style:none;margin:0;padding:0}
ul.checks li{padding:8px 0;border-bottom:1px solid var(--line);font-size:14px}
ul.checks li .btn, ul.checks li button{margin-left:8px;vertical-align:middle}
code,pre{display:block;margin-top:4px;background:var(--bg);border-radius:6px;padding:6px 8px;font-size:12px;white-space:pre-wrap;overflow-wrap:anywhere;overflow-x:auto;word-break:normal}
.row{display:flex;justify-content:space-between;gap:8px;align-items:center;padding:8px 0;border-bottom:1px solid var(--line);font-size:14px}
.banner{padding:10px 12px;border-radius:8px;background:#fff4d6;color:#6a4b00;margin:10px 0}
@media (prefers-color-scheme:dark){.banner{background:#3a2e12;color:#ffd98a}}
#modal{position:fixed;inset:0;background:rgba(0,0,0,.45);display:none;align-items:center;justify-content:center;padding:16px}
#modal.show{display:flex}
.dialog{background:var(--card);border-radius:12px;max-width:640px;width:100%;padding:16px;max-height:80vh;overflow:auto}
pre{white-space:pre-wrap;overflow-wrap:anywhere;overflow-x:auto;word-break:normal;background:var(--bg);padding:10px;border-radius:8px;font-size:12px}
#modal-root-hint{display:none}
.hidden{display:none}
body[data-readonly="1"] .ops, body[data-readonly="1"] [data-action]{display:none}
.quick{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:10px;margin:14px 0}
.quick button{padding:16px 12px;font-size:16px;font-weight:700;border-radius:12px}
label{display:block;font-size:13px;margin:8px 0 4px;color:var(--muted)}
input,select{width:100%;padding:8px;border:1px solid var(--line);border-radius:8px;background:var(--bg);color:var(--text)}
input[type=checkbox]{width:auto;padding:0;margin:0 6px 0 0;vertical-align:middle;flex:none}
label.inline,.opt-card label{display:inline-flex;align-items:center;justify-content:flex-start;gap:6px;margin:8px 0 0;color:var(--text);width:auto}
.opt-card{border:1px solid var(--line);border-radius:10px;padding:10px;margin:8px 0}
textarea{width:100%;min-height:84px;padding:8px;border:1px solid var(--line);border-radius:8px;background:var(--bg);color:var(--text);font-family:inherit}
.pills{display:flex;flex-wrap:wrap;gap:8px;margin:8px 0}
.pill{border:1px solid var(--line);border-radius:999px;padding:4px 10px;font-size:12px}
.ssh-opts{display:flex;flex-wrap:wrap;gap:14px;margin:8px 0}
.ssh-opts label{display:inline-flex;align-items:center;gap:6px;margin:0;color:var(--text);width:auto}
"""

_WEB_JS = r"""
(function(){
  var token = new URLSearchParams(location.search).get('token') || '';
  var csrf = document.querySelector('meta[name="tuxmend-csrf"]').getAttribute('content') || '';
  var readonly = document.body.getAttribute('data-readonly') === '1';
  var isRoot = document.body.getAttribute('data-root') === '1';
  function headers(json){
    var h = {};
    if (token) h['X-Tuxmend-Token'] = token;
    if (csrf) h['X-Tuxmend-CSRF'] = csrf;
    if (json) h['Content-Type'] = 'application/json';
    return h;
  }
  function api(path, opt){
    opt = opt || {};
    return fetch(path, {method: opt.method || 'GET', headers: headers(!!opt.body), body: opt.body ? JSON.stringify(opt.body) : undefined})
      .then(function(r){ return r.json().then(function(d){ if(!r.ok) throw new Error(d.detail || d.error || ('HTTP '+r.status)); return d; }); });
  }
  function el(tag, cls, text){
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = text;
    return n;
  }
  var skipped = {};
  function showTab(id){
    document.querySelectorAll('[data-panel]').forEach(function(p){ p.classList.toggle('hidden', p.getAttribute('data-panel') !== id); });
    document.querySelectorAll('[data-tab]').forEach(function(btn){
      var on = btn.getAttribute('data-tab') === id;
      btn.classList.toggle('active', on);
      btn.classList.toggle('ghost', !on);
    });
  }
  document.querySelectorAll('[data-tab]').forEach(function(btn){
    btn.addEventListener('click', function(){ showTab(btn.getAttribute('data-tab')); });
  });
  showTab('overview');
  var modal = document.getElementById('modal');
  var pending = null;
  function openModal(title, planText, confirmId){
    document.getElementById('modal-title').textContent = title;
    document.getElementById('modal-plan').textContent = planText;
    pending = confirmId;
    var ok = document.getElementById('modal-ok');
    var hint = document.getElementById('modal-root-hint');
    if (!isRoot){
      if (ok) ok.style.display = 'none';
      if (hint){
        hint.style.display = 'block';
        hint.textContent = '当前非 root，只能预览；执行修改请运行 sudo tuxmend web';
      }
    } else {
      if (ok) ok.style.display = '';
      if (hint) hint.style.display = 'none';
    }
    modal.classList.add('show');
  }
  function formVal(id){
    var n = document.getElementById(id);
    return n ? n.value : '';
  }
  document.getElementById('modal-cancel').onclick = function(){ modal.classList.remove('show'); pending = null; };
  document.getElementById('modal-ok').onclick = function(){
    if (!pending) return;
    api('/api/apply', {method:'POST', body:{confirm_id: pending}}).then(function(r){
      document.getElementById('modal-plan').textContent = JSON.stringify(r, null, 2);
      pending = null;
      api('/api/doctor?refresh=1').then(refreshAll).catch(refreshAll);
    }).catch(function(e){ document.getElementById('modal-plan').textContent = '执行失败：' + e.message; });
  };
  function preview(action, params){
    if (readonly) return;
    api('/api/preview', {method:'POST', body:{action: action, params: params || {}}}).then(function(r){
      openModal(r.title || action, r.plain || JSON.stringify(r, null, 2), r.confirm_id);
    }).catch(function(e){ alert(e.message); });
  }
  document.querySelectorAll('[data-action]').forEach(function(btn){
    btn.addEventListener('click', function(){
      var action = btn.getAttribute('data-action');
      var params = {};
      if (action === 'optimize'){
        var picked = [];
        document.querySelectorAll('.opt-pick:checked').forEach(function(c){ picked.push(c.value); });
        if (picked.length) params.only = picked.join(',');
      }
      if (action === 'tz_set') params.timezone = formVal('tz-select');
      if (action === 'hostname_set') params.hostname = formVal('hostname-input');
      if (action === 'mirror_set') params.name = formVal('mirror-select');
      if (action === 'notify_save'){
        params.webhook = formVal('notify-webhook');
        params.wecom_webhook = formVal('notify-wecom');
        params.telegram_bot_token = formVal('notify-tg-token');
        params.telegram_chat_id = formVal('notify-tg-chat');
      }
      if (action === 'fleet_add'){
        params.name = formVal('fleet-name');
        params.host = formVal('fleet-host');
        params.port = formVal('fleet-port') || '22';
        params.user = formVal('fleet-user');
        params.identity_file = formVal('fleet-identity');
      }
      if (action === 'update_all' && !document.getElementById('update-all-confirm').checked){
        alert('全部系统更新需要先勾选确认：可能短暂重启服务');
        return;
      }
      if (action === 'swap_create') params.size = formVal('swap-size') || '2G';
      preview(action, params);
    });
  });
  var doctorBtn = document.getElementById('quick-doctor');
  if (doctorBtn) doctorBtn.onclick = function(){
    api('/api/doctor?refresh=1').then(refreshAll).catch(refreshAll);
  };
  function fillList(id, rows, render){
    var box = document.getElementById(id);
    if (!box) return;
    box.textContent = '';
    (rows || []).forEach(function(row){ box.appendChild(render(row)); });
  }
  function refreshAll(){
    api('/api/doctor').then(function(d){
      document.getElementById('score').textContent = d.score == null ? '?' : d.score;
      document.getElementById('score').className = 'score ' + (d.level || 'yellow');
      document.getElementById('conclusion').textContent = d.conclusion || '';
      var auditScore = document.getElementById('audit-score');
      if (auditScore) auditScore.textContent = '安全审计分 ' + (d.audit_score == null ? '未知' : d.audit_score) + '/100';
      var counts = d.counts || {};
      var countsBox = document.getElementById('counts');
      if (countsBox) countsBox.textContent = '绿 ' + (counts.green || 0) + ' / 黄 ' + (counts.yellow || 0) + ' / 红 ' + (counts.red || 0);
      fillList('checks', d.checks, function(ch){
        var li = el('li');
        var key = ch.name || '';
        if (skipped[key]) li.className = 'skipped';
        li.appendChild(el('strong', null, key));
        li.appendChild(document.createTextNode('：' + (ch.detail || '')));
        var aptHint = /软件源索引为空|尚未更新缓存/.test(ch.detail || '');
        if (aptHint) li.appendChild(el('span', 'muted', '；点右侧按钮可先刷新软件源索引'));
        var lockout = /SSH 安全|防火墙|暴露端口/.test(ch.name || '');
        if (ch.level !== 'green'){
          var tag = skipped[key] ? '[已跳过]' : (ch.issue_tag || (ch.web_action ? '[可交互修复]' : '[手动核对]'));
          li.appendChild(el('span', 'muted', ' ' + tag));
        }
        if (ch.fix_cmd && (readonly || lockout || !ch.web_action)) li.appendChild(el('code', null, ch.fix_cmd));
        if (!readonly && ch.web_action && ch.level !== 'green' && !skipped[key]){
          var labels = {clean:'预览并清理', update:'预览并打安全补丁', optimize:'预览并优化',
                        ntp_on:'预览并开启 NTP', auto_update_on:'预览并开启自动更新',
                        apt_update:'预览并刷新索引',
                        mirror_set:'预览并换源', tz_set:'预览并改时区'};
          var b = el('button', 'btn', labels[ch.web_action] || '预览并修复');
          b.onclick = function(){ preview(ch.web_action); };
          li.appendChild(b);
        }
        if (ch.level !== 'green'){
          var skipBtn = el('button', 'btn ghost skip', skipped[key] ? '恢复处理' : '暂不处理');
          skipBtn.onclick = function(){
            if (skipped[key]) delete skipped[key]; else skipped[key] = true;
            refreshAll();
          };
          li.appendChild(skipBtn);
        }
        return li;
      });
    }).catch(function(){});
    api('/api/clean').then(function(d){
      document.getElementById('clean-sum').textContent = '预计可回收 ' + (d.reclaimable_human || '');
      fillList('clean-plan', d.plan, function(p){ var div = el('div', 'row'); div.appendChild(el('span', null, (p.label||'') + ' ' + (p.path||''))); return div; });
    }).catch(function(){});
    api('/api/update').then(function(d){
      var c = d.check || {};
      var unknown = c.pending_updates == null || c.security_updates == null || c.apt_lists_ready === false;
      document.getElementById('update-sum').textContent = unknown
        ? '未知（软件源索引为空，请先执行 apt update）'
        : ('待更新 ' + c.pending_updates + '，安全更新 ' + c.security_updates +
           '，重启 ' + ((c.reboot && c.reboot.required) ? '需要' : '不需要'));
    }).catch(function(){});
    api('/api/optimize').then(function(d){
      fillList('optimize-items', (d.report && d.report.items) || [], function(it){
        var div = el('div', 'opt-card');
        var title = it.name || '';
        var rec = it.recommended;
        var detail = String(it.detail || '') + ' ' + String(rec || '');
        var already = it.status === 'ok' && (detail.indexOf('已达标') >= 0 || detail.indexOf('保持原值') >= 0 || detail.indexOf('够用') >= 0 || detail.indexOf('已较低') >= 0);
        if (!it.id || it.status === 'info'){
          title = it.name || '';
        } else if (already){
          title += '  已达标，保持原值不变';
        } else if (it.current == null && (rec == null || rec === '' || rec === '-')){
          title += '  当前未设置';
        } else if (it.current == null){
          title += '  当前未设置 → 目标 ' + rec;
        } else if (rec == null || rec === '' || rec === '-'){
          title += '  当前 ' + it.current;
        } else {
          title += '  当前 ' + it.current + ' → 目标 ' + rec;
        }
        div.appendChild(el('strong', null, title));
        div.appendChild(el('div', 'muted', it.plain || it.detail || ''));
        if (!readonly && it.id && it.status === 'suggest'){
          var lab = el('label');
          var ck = document.createElement('input');
          ck.type = 'checkbox'; ck.className = 'opt-pick'; ck.value = it.id; ck.checked = true;
          lab.appendChild(ck);
          lab.appendChild(document.createTextNode('应用这一项'));
          div.appendChild(lab);
        }
        return div;
      });
    }).catch(function(){});
    api('/api/startup').then(function(d){
      document.getElementById('startup-note').textContent = (d.report && d.report.note) || '';
      fillList('startup-units', (d.report && d.report.units) || [], function(u){
        var div = el('div', 'row');
        div.appendChild(el('span', null, u.unit + ' · ' + u.advice));
        if (!readonly && u.class !== 'protected'){
          var b = el('button', 'btn ghost', '预览禁用');
          b.onclick = function(){ preview('startup_disable', {unit: u.unit}); };
          div.appendChild(b);
        }
        return div;
      });
    }).catch(function(){});
    api('/api/fleet').then(function(d){
      fillList('fleet-hosts', d.hosts || [], function(h){
        var div = el('div', 'row');
        div.appendChild(el('span', null, (h.name||'') + ' ' + (h.host||'') + ':' + (h.port||22)));
        if (!readonly){
          var b = el('button', 'btn ghost', '删除');
          b.onclick = function(){ preview('fleet_remove', {name: h.name}); };
          div.appendChild(b);
        }
        return div;
      });
    }).catch(function(){});
    api('/api/notify').then(function(d){
      var c = d.config || {};
      var hint = document.getElementById('notify-status');
      if (hint) hint.textContent = '当前：Webhook ' + (c.webhook || '未配置') +
        '；企业微信 ' + (c.wecom_webhook || '未配置') +
        '；Telegram ' + (c.telegram_bot_token || '未配置');
    }).catch(function(){});
    api('/api/settings').then(function(d){
      var box = document.getElementById('settings-sum');
      var ntpText = (d.ntp_available === false || d.ntp == null || d.ntp === '')
        ? '不可用（非 systemd 环境）' : d.ntp;
      if (box) box.textContent = '时区 ' + (d.timezone||'未知') + ' · NTP ' + ntpText + ' · 主机名 ' + (d.hostname||'未知');
      var ntpBtn = document.querySelector('[data-action="ntp_on"]');
      if (ntpBtn) ntpBtn.style.display = d.ntp_available ? '' : 'none';
      var sel = document.getElementById('tz-select');
      if (sel && d.timezones){
        sel.textContent = '';
        var zones = d.timezones.slice();
        if (d.timezone && zones.indexOf(d.timezone) < 0) zones.unshift(d.timezone);
        zones.forEach(function(z){
          var o = document.createElement('option');
          o.value = z; o.textContent = z;
          if (z === d.timezone) o.selected = true;
          sel.appendChild(o);
        });
      }
      var hn = document.getElementById('hostname-input');
      if (hn && d.hostname) hn.value = d.hostname;
    }).catch(function(){});
    api('/api/mirror').then(function(d){
      var box = document.getElementById('mirror-sum');
      if (!box) return;
      var rec = d.recommended ? ('推荐 ' + d.recommended) : (d.error || '');
      box.textContent = (d.family || '') + ' ' + rec;
    }).catch(function(){});
    api('/api/update').then(function(d){
      var c = d.check || {};
      var pkgs = document.getElementById('update-pkgs');
      if (pkgs){
        if (c.pending_updates == null || c.apt_lists_ready === false){
          pkgs.textContent = '';
        } else {
          pkgs.textContent = '待更新包：' + ((c.pending_packages||[]).slice(0,20).join(', ') || '无');
        }
      }
      var au = document.getElementById('auto-update-sum');
      if (au) au.textContent = ((c.auto_update||{}).detail) || '';
      var unknown = c.pending_updates == null || c.apt_lists_ready === false;
      document.querySelectorAll('[data-section="update"] [data-action="update"], [data-section="update"] [data-action="update_all"]').forEach(function(btn){
        btn.style.display = unknown ? 'none' : '';
      });
      var aptBtn = document.getElementById('apt-refresh');
      if (aptBtn) aptBtn.style.display = unknown ? '' : 'none';
    }).catch(function(){});
    api('/api/clean').then(function(d){
      var dk = document.getElementById('docker-sum');
      if (!dk) return;
      var info = d.docker || {};
      dk.textContent = info.available ? ('Docker 悬空镜像 ' + (info.dangling_count||0) + ' 个，构建缓存可单独清理') : (info.note || '');
      var dockerBtn = document.getElementById('docker-clean-btn');
      if (dockerBtn) dockerBtn.style.display = info.available ? '' : 'none';
    }).catch(function(){});
    api('/api/ports').then(function(d){
      var box = document.getElementById('ports-sum');
      if (!box) return;
      var high = d.high_risk || [];
      var fw = d.firewall || {};
      var lines = [];
      lines.push('防火墙：' + (fw.detail || '未知'));
      if (high.length){
        lines.push('高危暴露：' + high.map(function(r){ return (r.port||'') + '/' + (r.proto||''); }).join(', '));
      } else {
        lines.push('未发现公网高危监听');
      }
      box.textContent = lines.join('；');
    }).catch(function(){});
    api('/api/logins').then(function(d){
      var box = document.getElementById('login-sum');
      if (!box) return;
      if (d.unreadable || !(d.sources||[]).length){
        box.textContent = d.note || '无权读取或无登录日志';
        return;
      }
      box.textContent =
        '成功 IP ' + ((d.success_ips||[]).join(', ') || '无') +
        '；暴破 ' + ((d.bruteforce||[]).map(function(x){return x.ip+'×'+x.count;}).join(', ') || '无');
    }).catch(function(){});
    var sshUserSel = document.getElementById('ssh-user');
    var sshUser = sshUserSel && sshUserSel.value ? sshUserSel.value : '';
    api('/api/ssh/status' + (sshUser ? ('?user=' + encodeURIComponent(sshUser)) : '')).then(function(d){
      renderSshStatus(d);
    }).catch(function(){});
    api('/api/security/status').then(function(d){
      var f = document.getElementById('fail2ban-sum');
      if (f) f.textContent = 'Fail2ban SSH 防爆破：' + ((d.fail2ban||{}).detail || '');
      var a = document.getElementById('autoupdate-sum');
      if (a) a.textContent = '自动安全补丁更新：' + ((d.auto_updates||{}).detail || '');
      var n = document.getElementById('netsec-sum');
      if (n) n.textContent = '内核网络防攻击 sysctl：' + (((d.network||{}).ok) ? '已达标' : '未全部达标');
    }).catch(function(){});
    api('/api/forward').then(function(d){
      var box = document.getElementById('forward-sum');
      if (box) box.textContent = d.note || '';
      var pills = document.getElementById('forward-pills');
      if (pills){
        pills.textContent = '';
        pills.appendChild(el('span', 'pill', 'IPv4 ' + (d.ipv4_on ? '开' : '关')));
        pills.appendChild(el('span', 'pill', 'IPv6 ' + (d.ipv6_on ? '开' : '关')));
      }
      var v4 = document.getElementById('forward-ipv4');
      var v6 = document.getElementById('forward-ipv6');
      if (v4) v4.checked = !!d.ipv4_on;
      if (v6) v6.checked = !!d.ipv6_on;
    }).catch(function(){});
    api('/api/swap').then(function(d){
      var box = document.getElementById('swap-sum');
      if (!box) return;
      var txt = 'Swap 总量 ' + (d.total == null ? '未知' : d.total) + '，已用 ' + (d.used == null ? '未知' : d.used);
      if (d.ours) txt += '；当前是 tuxmend 管理的 Swap';
      if ((d.blockers||[]).length) txt += '；' + d.blockers.join('；');
      box.textContent = txt;
      var createBtn = document.getElementById('swap-create-btn');
      if (createBtn) createBtn.disabled = !!(d.blockers && d.blockers.length);
    }).catch(function(){});
    api('/api/audit-log').then(function(d){
      var items = d.items || [];
      var box = document.getElementById('audit-log');
      if (!items.length){
        if (box) box.textContent = '暂无操作记录';
        return;
      }
      fillList('audit-log', items, function(it){
        var div = el('div', 'row');
        div.appendChild(el('span', null, (it.time||'') + ' ' + (it.action||'') + ' ' + (it.mode||'') + ' ' + (it.ok?'成功':'失败') + ' ' + (it.summary||'')));
        return div;
      });
    }).catch(function(){});
  }
  var refreshBtn = document.getElementById('refresh');
  if (refreshBtn) refreshBtn.onclick = function(){
    api('/api/doctor?refresh=1').then(refreshAll).catch(refreshAll);
  };
  var fleetBtn = document.getElementById('fleet-refresh');
  if (fleetBtn) fleetBtn.onclick = function(){ preview('fleet_check'); };
  var mirrorTest = document.getElementById('mirror-test');
  if (mirrorTest) mirrorTest.onclick = function(){
    api('/api/mirror?test=1').then(function(d){
      var box = document.getElementById('mirror-sum');
      if (!box) return;
      var lines = (d.results || []).map(function(x){
        var line = x.name + ' ' + (x.ok ? '通' : '不通') + ' ' + x.ms + 'ms';
        if (!x.ok) line += ' ' + (x.error || (x.code ? ('HTTP ' + x.code) : '未知原因'));
        return line;
      });
      box.textContent = lines.join('；') + (d.recommended ? '；推荐 ' + d.recommended : '');
    }).catch(function(e){ alert(e.message); });
  };
  function renderSshStatus(d){
    var pills = document.getElementById('ssh-pills');
    if (pills){
      pills.textContent = '';
      if (d.installed === false){
        pills.appendChild(el('span', 'pill', d.detail || '未安装 OpenSSH 服务'));
      } else {
        var st = d.settings || {};
        [['当前端口', (d.ports||[]).join(',') || d.port || '未知'],
         ['密码登录', st.passwordauthentication || '未知'],
         ['Root 登录', st.permitrootlogin || '未知'],
         ['已配公钥数', d.key_count],
         ['服务/Socket', (d.service||'') + ((d.socket&&d.socket.active)?' / socket':'')]].forEach(function(pair){
          pills.appendChild(el('span', 'pill', pair[0] + ' ' + pair[1]));
        });
      }
    }
    var warn = document.getElementById('ssh-warn');
    if (warn) warn.textContent = (d.risk_warnings||[]).join('；');
    var port = document.getElementById('ssh-port');
    if (port && d.port) port.value = d.port;
    var st = d.settings || {};
    var rootSel = document.getElementById('ssh-root');
    if (rootSel && st.permitrootlogin){
      var rootVal = String(st.permitrootlogin).split(/\s+/)[0];
      if ([].some.call(rootSel.options, function(o){ return o.value === rootVal; })) rootSel.value = rootVal;
    }
    var tries = document.getElementById('ssh-max-tries');
    if (tries && st.maxauthtries) tries.value = String(st.maxauthtries).split(/\s+/)[0];
    var noEmpty = document.getElementById('ssh-no-empty');
    if (noEmpty && st.permitemptypasswords) noEmpty.checked = String(st.permitemptypasswords).toLowerCase() !== 'yes';
    var noX11 = document.getElementById('ssh-no-x11');
    if (noX11 && st.x11forwarding) noX11.checked = String(st.x11forwarding).toLowerCase() !== 'yes';
    var sel = document.getElementById('ssh-user');
    if (sel){
      var cur = sel.value || d.user;
      sel.textContent = '';
      (d.users||[]).forEach(function(u){
        var o = document.createElement('option');
        o.value = u.name; o.textContent = u.name;
        if (u.name === cur) o.selected = true;
        sel.appendChild(o);
      });
    }
    var keys = d.keys || [];
    if (!keys.length){
      var box = document.getElementById('ssh-keys');
      if (box) box.textContent = '当前用户还没有配置公钥';
    } else {
      fillList('ssh-keys', keys, function(k){
        var div = el('div', 'row');
        div.appendChild(el('span', null, '#' + k.index + ' ' + k.type + ' ' + (k.comment||'') + ' ' + k.fingerprint));
        if (!readonly){
          var b = el('button', 'btn ghost', '删除');
          b.onclick = function(){
            api('/api/ssh/remove-key', {method:'POST', body:{selector: String(k.index), user: formVal('ssh-user'), apply:false}}).then(function(r){
              if (!confirm((r.plan||[]).join('\\n') + '\\n确认删除？')) return;
              return api('/api/ssh/remove-key', {method:'POST', body:{selector: String(k.index), user: formVal('ssh-user'), apply:true}});
            }).then(function(){ refreshAll(); }).catch(function(e){ alert(e.message); });
          };
          div.appendChild(b);
        }
        return div;
      });
    }
  }
  var sshUserSelect = document.getElementById('ssh-user');
  if (sshUserSelect) sshUserSelect.onchange = function(){
    var user = sshUserSelect.value;
    api('/api/ssh/status?user=' + encodeURIComponent(user)).then(renderSshStatus).catch(function(e){ alert(e.message); });
  };
  function sshHardenParams(){
    var portVal = formVal('ssh-port');
    return {
      port: portVal ? parseInt(portVal, 10) : null,
      password_auth: document.getElementById('ssh-disable-password') && document.getElementById('ssh-disable-password').checked ? false : null,
      permit_root_login: formVal('ssh-root') || null,
      permit_empty_passwords: document.getElementById('ssh-no-empty') && document.getElementById('ssh-no-empty').checked ? false : null,
      x11_forwarding: document.getElementById('ssh-no-x11') && document.getElementById('ssh-no-x11').checked ? false : null,
      max_auth_tries: formVal('ssh-max-tries') ? parseInt(formVal('ssh-max-tries'), 10) : null,
      open_firewall: !(document.getElementById('ssh-open-fw') && !document.getElementById('ssh-open-fw').checked),
      user: formVal('ssh-user') || null
    };
  }
  var sshPreview = document.getElementById('ssh-preview');
  if (sshPreview) sshPreview.onclick = function(){
    if (readonly) return;
    api('/api/ssh/harden', {method:'POST', body: Object.assign({apply:false}, sshHardenParams())}).then(function(r){
      var text = (r.plan||[]).join('\n') + (r.error ? ('\n' + r.error) : '') + (r.reminder ? ('\n' + r.reminder) : '');
      var out = document.getElementById('ssh-preview-out');
      if (out){ out.textContent = text; out.classList.remove('hidden'); }
      openModal('SSH 加固预览', text, null);
      var ok = document.getElementById('modal-ok');
      if (ok) ok.style.display = 'none';
    }).catch(function(e){ alert(e.message); });
  };
  var sshApply = document.getElementById('ssh-apply');
  if (sshApply) sshApply.onclick = function(){
    if (readonly) return;
    api('/api/ssh/harden', {method:'POST', body: Object.assign({apply:false}, sshHardenParams())}).then(function(r){
      if (r.refused || r.error){ alert(r.error || '已拒绝'); return; }
      if (!confirm((r.plan||[]).join('\n') + '\n' + (r.reminder||'') + '\n确认应用加固？请确保另有入口。')) return;
      return api('/api/ssh/harden', {method:'POST', body: Object.assign({apply:true}, sshHardenParams())});
    }).then(function(){ refreshAll(); }).catch(function(e){ alert(e.message); });
  };
  var sshRestore = document.getElementById('ssh-restore');
  if (sshRestore) sshRestore.onclick = function(){
    if (readonly) return;
    api('/api/ssh/restore', {method:'POST', body:{apply:false}}).then(function(r){
      if (r.refused || r.error){ alert(r.error || '没有可回滚备份'); return; }
      if (!confirm((r.plan||[]).join('\n') + '\n确认回滚？')) return;
      return api('/api/ssh/restore', {method:'POST', body:{apply:true}});
    }).then(function(){ refreshAll(); }).catch(function(e){ alert(e.message); });
  };
  var sshAdd = document.getElementById('ssh-add-key');
  if (sshAdd) sshAdd.onclick = function(){
    if (readonly) return;
    var key = formVal('ssh-pubkey');
    api('/api/ssh/add-key', {method:'POST', body:{pubkey:key, user: formVal('ssh-user'), apply:false}}).then(function(r){
      if (r.error){ alert(r.error); return; }
      if (!confirm((r.plan||[]).join('\n') + '\n确认添加公钥？')) return;
      return api('/api/ssh/add-key', {method:'POST', body:{pubkey:key, user: formVal('ssh-user'), apply:true}});
    }).then(function(){ refreshAll(); }).catch(function(e){ alert(e.message); });
  };
  var fwdBtn = document.getElementById('forward-apply');
  if (fwdBtn) fwdBtn.onclick = function(){
    preview('forward_set', {
      ipv4: document.getElementById('forward-ipv4').checked ? 'on' : 'off',
      ipv6: document.getElementById('forward-ipv6').checked ? 'on' : 'off'
    });
  };
  var netRestore = document.getElementById('netsec-restore');
  if (netRestore) netRestore.onclick = function(){
    if (readonly) return;
    api('/api/security/net', {method:'POST', body:{apply:false, restore:true}}).then(function(r){
      if (!confirm((r.plan||[]).join('\n') + '\n确认还原内核网络防护？')) return;
      return api('/api/security/net', {method:'POST', body:{apply:true, restore:true}});
    }).then(function(){ refreshAll(); }).catch(function(e){ alert(e.message); });
  };
  refreshAll();
})();
"""


def _web_render_home(doc, mon, ports, session=None):
    """服务端渲染首页。数据全部 html.escape；操作按钮由前端按 readonly 决定。"""
    session = session or {}
    esc = lambda v: html.escape("" if v is None else str(v), quote=True)  # noqa: E731
    level = doc.get("level") if doc.get("level") in ("green", "yellow", "red") else "yellow"
    checks_html = []
    for ch in doc.get("checks") or []:
        action = _web_safe_actions_for_check(ch)
        ch = dict(ch)
        if action:
            ch["web_action"] = action
        name = str(ch.get("name") or "")
        lockout = name in ("SSH 安全", "防火墙", "暴露端口")
        apt_hint = ("软件源索引为空" in str(ch.get("detail") or "")
                    or "尚未更新缓存" in str(ch.get("detail") or ""))
        show_cmd = ch.get("fix_cmd") and (lockout or not action or session.get("readonly"))
        fix = f"<code>{esc(ch.get('fix_cmd'))}</code>" if show_cmd else ""
        hint = ' <span class="muted">；点右侧按钮可先刷新软件源索引</span>' if apt_hint else ""
        tag = ""
        skip = ""
        if ch.get("level") != "green":
            info = classify_doctor_check(ch)
            tag = f' <span class="muted">{esc(info.get("tag") or "")}</span>'
            skip = '<button class="btn ghost skip" type="button">暂不处理</button>'
        btn = ""
        if action and not session.get("readonly") and ch.get("level") != "green":
            btn = f'<button class="btn" data-action="{esc(action)}" type="button">预览并处理</button>'
        checks_html.append(
            f'<li><strong>{esc(ch.get("name"))}</strong>：{esc(ch.get("detail"))}{hint}{tag}{fix}{btn}{skip}</li>')
    mem = mon.get("memory") or {}
    mem_pct = _web_pct(mem.get("used_percent"))
    readonly = "1" if session.get("readonly") else "0"
    is_root = "1" if session.get("is_root") else "0"
    root_banner = ""
    if not session.get("readonly") and not session.get("is_root"):
        root_banner = ('<div class="banner">当前不是 root。页面可以预览计划，'
                       "真正执行写操作请用 sudo tuxmend web 重新打开面板。</div>")
    readonly_banner = ('<div class="banner">当前是 --readonly 只读模式，不会执行任何写操作。</div>'
                       if session.get("readonly") else "")
    csrf = esc(session.get("csrf") or "")
    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="tuxmend-csrf" content="{csrf}">
<link rel="icon" type="image/svg+xml" href="{_LOGO_FAVICON_HREF}">
<title>tuxmend 安全操作面板</title>
<style>{_WEB_CSS}</style>
</head>
<body data-readonly="{readonly}" data-root="{is_root}">
<div class="wrap">
<h1>{_LOGO_HEADER_SVG}tuxmend 安全操作面板</h1>
<div class="sub">{esc(mon.get("host"))} · {esc(mon.get("os"))} · 默认只监听本机，写操作需两步确认</div>
{readonly_banner}{root_banner}
<div class="tabs">
<button class="active" data-tab="overview" type="button">体检与概览</button>
<button class="ghost" data-tab="maintain" type="button">系统维护</button>
<button class="ghost" data-tab="perf" type="button">性能与基础</button>
<button class="ghost" data-tab="security" type="button">安全防护</button>
<button class="ghost" data-tab="ops" type="button">运维扩展</button>
</div>
<section class="card" data-panel="overview">
<h2>体检与概览</h2>
<div><span id="score" class="score {level}">{esc(doc.get("score", "?"))}</span><small>/100 综合健康分</small></div>
<div class="muted" id="audit-score">安全审计分 {esc(doc.get("audit_score") if doc.get("audit_score") is not None else "未知")}/100</div>
<div class="counts muted" id="counts">绿 {esc((doc.get("counts") or {}).get("green", 0))} / 黄 {esc((doc.get("counts") or {}).get("yellow", 0))} / 红 {esc((doc.get("counts") or {}).get("red", 0))}</div>
<div id="conclusion">{esc(doc.get("conclusion"))}</div>
<div class="quick ops">
<button class="btn" id="quick-doctor" type="button">一键体检</button>
<button class="btn" data-action="clean" type="button">一键清理</button>
<button class="btn" data-action="update" type="button">一键打安全补丁</button>
<button class="btn" data-action="optimize" type="button">一键加速优化</button>
</div>
<p><button class="btn" id="refresh" type="button">刷新体检</button></p>
<ul class="checks" id="checks">{''.join(checks_html)}</ul>
</section>
<section class="card hidden" data-panel="maintain">
<h2>系统维护</h2>
<div class="subcard" data-section="mirror">
<h3>测速换源</h3>
<p id="mirror-sum" class="muted"></p>
<label>镜像</label>
<select id="mirror-select">
<option value="official">官方源 official</option>
<option value="tuna">清华 TUNA</option>
<option value="ustc">中科大 USTC</option>
<option value="aliyun">阿里云</option>
<option value="tencent">腾讯云</option>
</select>
<p class="ops"><button class="btn" id="mirror-test" type="button">测速</button>
<button class="btn" data-action="mirror_set" type="button">预览并换源</button></p>
</div>
<div class="subcard" data-section="update">
<h3>软件更新与自动安全更新</h3>
<p id="update-sum" class="muted"></p>
<p id="update-pkgs" class="muted"></p>
<p id="auto-update-sum" class="muted"></p>
<p class="ops"><button class="btn" id="apt-refresh" data-action="apt_update" type="button" style="display:none">预览并刷新软件源索引</button></p>
<p class="ops"><button class="btn" data-action="update" type="button">预览并安装安全更新</button></p>
<p class="ops"><label class="inline"><input id="update-all-confirm" type="checkbox"> 我知道全部系统更新可能短暂重启服务</label>
<button class="btn ghost" data-action="update_all" type="button">预览并全部更新</button></p>
<p class="ops"><button class="btn" data-action="auto_update_on" type="button">开启自动安全更新</button>
<button class="btn ghost" data-action="auto_update_off" type="button">关闭自动安全更新</button></p>
</div>
<div class="subcard" data-section="clean">
<h3>垃圾与 Docker 清理</h3>
<p id="clean-sum" class="muted"></p>
<div id="clean-plan"></div>
<p id="docker-sum" class="muted"></p>
<p class="ops"><button class="btn" data-action="clean" type="button">预览并清理</button>
<button class="btn ghost" id="docker-clean-btn" data-action="clean_docker" type="button" style="display:none">预览并清理 Docker 缓存</button></p>
</div>
</section>
<section class="card hidden" data-panel="perf">
<h2>性能与基础</h2>
<div class="subcard" data-section="optimize">
<h3>系统加速优化与还原</h3>
<div id="optimize-items"></div>
<p class="ops"><button class="btn" data-action="optimize" type="button">预览并应用所选</button>
<button class="btn ghost" data-action="optimize_restore" type="button">预览并全部还原</button></p>
</div>
<div class="subcard" data-section="forward">
<h3>路由转发 / IP Forwarding — Docker、WireGuard、Tailscale、中转节点常用</h3>
<p id="forward-sum" class="muted"></p>
<div class="pills" id="forward-pills"></div>
<p class="ops"><label class="inline"><input id="forward-ipv4" type="checkbox"> IPv4 转发</label>
<label class="inline"><input id="forward-ipv6" type="checkbox"> IPv6 转发</label></p>
<p class="ops"><button class="btn" id="forward-apply" type="button">预览并应用转发开关</button></p>
<p class="muted">普通网站/数据库不要打开。只有当路由、VPN 或容器需要转发时再开。</p>
</div>
<div class="subcard" data-section="swap">
<h3>Swap 管理</h3>
<p id="swap-sum" class="muted"></p>
<label>大小</label>
<select id="swap-size">
<option value="1G">1G</option>
<option value="2G" selected>2G</option>
<option value="4G">4G</option>
<option value="8G">8G</option>
</select>
<p class="ops"><button class="btn" id="swap-create-btn" data-action="swap_create" type="button">创建/重建 Swap</button>
<button class="btn ghost" data-action="swap_remove" type="button">移除 tuxmend Swap</button></p>
</div>
<div class="subcard" data-section="startup">
<h3>开机自启管理</h3>
<p id="startup-note" class="muted"></p>
<div id="startup-units"></div>
</div>
<div class="subcard" data-section="settings">
<h3>基础设置</h3>
<p id="settings-sum" class="muted"></p>
<label>时区</label>
<select id="tz-select"></select>
<p class="ops"><button class="btn" data-action="tz_set" type="button">预览并改时区</button>
<button class="btn ghost" data-action="ntp_on" type="button">预览并开启 NTP</button></p>
<label>主机名</label>
<input id="hostname-input" type="text" maxlength="253">
<p class="ops"><button class="btn" data-action="hostname_set" type="button">预览并改主机名</button></p>
</div>
</section>
<section class="card hidden" data-panel="security">
<h2>安全防护</h2>
<div class="subcard" data-section="ports">
<h3>高危暴露端口与防火墙状态</h3>
<p id="ports-sum" class="muted"></p>
<p class="muted">防火墙启用请先确认 SSH 端口已放行。可复制：sudo tuxmend init --apply</p>
</div>
<div class="subcard" data-section="logins">
<h3>登录与 SSH 暴破检测</h3>
<p id="login-sum" class="muted"></p>
</div>
<div class="subcard" data-section="ssh-harden">
<h3>SSH 安全加固</h3>
<div class="pills" id="ssh-pills"></div>
<p id="ssh-warn" class="muted"></p>
<label for="ssh-port">SSH 端口</label>
<input id="ssh-port" type="number" min="22" max="65535">
<div class="ssh-opts">
<label for="ssh-disable-password"><input id="ssh-disable-password" type="checkbox"> 关闭密码登录</label>
<label for="ssh-no-empty"><input id="ssh-no-empty" type="checkbox" checked> 禁空密码</label>
<label for="ssh-no-x11"><input id="ssh-no-x11" type="checkbox" checked> 禁 X11 转发</label>
<label for="ssh-open-fw"><input id="ssh-open-fw" type="checkbox" checked> 自动放行新端口</label>
</div>
<label for="ssh-root">Root 登录策略</label>
<select id="ssh-root">
<option value="prohibit-password">prohibit-password</option>
<option value="no">no</option>
<option value="yes">yes</option>
</select>
<label for="ssh-max-tries">最大重试次数</label>
<input id="ssh-max-tries" type="number" min="1" max="10" value="3">
<p class="muted">关闭密码登录前必须已有公钥。改端口后请同步云安全组，并另开新会话验证。防火墙重置仍只给命令，不在网页一键执行。</p>
<p class="ops"><button class="btn ghost" id="ssh-preview" type="button">预览变更（Dry-Run）</button>
<button class="btn" id="ssh-apply" type="button">确认应用加固</button>
<button class="btn ghost" id="ssh-restore" type="button">一键回滚上次 SSH 配置</button></p>
<pre id="ssh-preview-out" class="hidden"></pre>
</div>
<div class="subcard" data-section="ssh-keys">
<h3>SSH 公钥管理</h3>
<label for="ssh-user">目标用户</label>
<select id="ssh-user"></select>
<div id="ssh-keys"></div>
<label for="ssh-pubkey">粘贴公钥</label>
<textarea id="ssh-pubkey" placeholder="ssh-ed25519 AAAA... comment"></textarea>
<p class="ops"><button class="btn" id="ssh-add-key" type="button">添加公钥</button></p>
</div>
<div class="subcard" data-section="common-security">
<h3>常见安全防护</h3>
<p id="fail2ban-sum" class="muted"></p>
<p class="ops"><button class="btn" data-action="security_fail2ban" type="button">一键安装启用 Fail2ban</button></p>
<p id="autoupdate-sum" class="muted"></p>
<p class="ops"><button class="btn" data-action="security_auto_updates" type="button">一键启用自动安全补丁</button></p>
<p id="netsec-sum" class="muted"></p>
<p class="ops"><button class="btn" data-action="security_net" type="button">一键加固内核网络</button>
<button class="btn ghost" id="netsec-restore" type="button">一键还原内核网络</button></p>
</div>
</section>
<section class="card hidden" data-panel="ops">
<h2>运维扩展</h2>
<div class="subcard" data-section="notify">
<h3>告警推送配置与测试</h3>
<p id="notify-status" class="muted"></p>
<label>Webhook HTTPS 地址</label>
<input id="notify-webhook" type="url" placeholder="https://example.com/hook">
<label>企业微信机器人 URL</label>
<input id="notify-wecom" type="url" placeholder="https://qyapi.weixin.qq.com/...">
<label>Telegram Bot Token</label>
<input id="notify-tg-token" type="password" placeholder="已配置则留空不改">
<label>Telegram Chat ID</label>
<input id="notify-tg-chat" type="text">
<p class="ops"><button class="btn" data-action="notify_save" type="button">保存配置</button>
<button class="btn ghost" data-action="notify_test" type="button">发送测试消息</button></p>
</div>
<div class="subcard" data-section="fleet">
<h3>多机巡检</h3>
<div id="fleet-hosts"></div>
<label>别名</label><input id="fleet-name" type="text">
<label>主机</label><input id="fleet-host" type="text">
<label>端口</label><input id="fleet-port" type="text" value="22">
<label>用户</label><input id="fleet-user" type="text">
<label>密钥路径</label><input id="fleet-identity" type="text">
<p class="ops"><button class="btn" data-action="fleet_add" type="button">预览并新增主机</button>
<button class="btn" id="fleet-refresh" type="button">立即巡检</button></p>
</div>
<div class="subcard" data-section="audit">
<h3>操作审计日志</h3>
<div id="audit-log"></div>
</div>
</section>
<p class="muted">内存已用 {esc(mem_pct if mem_pct is not None else "未知")}%。SSH 加固带防锁死检查，改完请另开新会话验证；防火墙重置仍只提供可复制命令。</p>
</div>
<div id="modal"><div class="dialog">
<h2 id="modal-title">确认计划</h2>
<pre id="modal-plan"></pre>
<p id="modal-root-hint" class="banner">当前非 root，只能预览；执行修改请运行 sudo tuxmend web</p>
<p><button class="btn" id="modal-ok" type="button">确认执行</button>
<button class="btn ghost" id="modal-cancel" type="button">取消</button></p>
</div></div>
<script>{_WEB_JS}</script>
</body>
</html>
"""


class _TuxmendHTTPServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 32

    def __init__(self, server_address, handler_class):
        if ":" in str(server_address[0]):
            self.address_family = socket.AF_INET6
        super().__init__(server_address, handler_class)


class _TuxmendWebHandler(http.server.BaseHTTPRequestHandler):
    server_version = "tuxmend"
    sys_version = ""
    protocol_version = "HTTP/1.1"
    timeout = 30

    def log_message(self, format, *args):  # noqa: A002
        pass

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
            pass

    def _send_json(self, status, data, extra_headers=None, head_only=False):
        body = json.dumps(data, ensure_ascii=False, default=str)
        self._send(status, body, "application/json; charset=utf-8",
                   extra_headers, head_only)

    def _authorized(self, query):
        expected = getattr(self.server, "tuxmend_token", None)
        if not expected:
            return False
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

    def _host_ok(self):
        hosts = self.headers.get_all("Host", [])
        return len(hosts) == 1 and _web_host_allowed(hosts[0], self.server.server_address[0])

    def _origin_ok(self):
        origin = self.headers.get("Origin") or self.headers.get("Referer")
        if not origin:
            return False
        try:
            parsed = urllib.parse.urlsplit(origin)
        except ValueError:
            return False
        host = (self.headers.get("Host") or "").strip().lower()
        target = (parsed.netloc or "").strip().lower()
        return parsed.scheme in ("http", "https") and target == host

    def _csrf_ok(self):
        expected = getattr(self.server, "tuxmend_csrf", None) or ""
        provided = self.headers.get("X-Tuxmend-CSRF") or ""
        if not expected or not provided:
            return False
        try:
            return secrets.compare_digest(provided.encode("utf-8"),
                                          expected.encode("utf-8"))
        except (TypeError, ValueError):
            return False

    def _read_json(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0 or length > _WEB_MAX_BODY:
            raise ValueError("请求体过大或为空")
        raw = self.rfile.read(length)
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("请求体必须是 JSON 对象")
        return data

    def _session(self):
        return {
            "readonly": bool(getattr(self.server, "tuxmend_readonly", False)),
            "is_root": os.geteuid() == 0,
            "csrf": getattr(self.server, "tuxmend_csrf", ""),
        }

    def do_GET(self):
        parsed = urllib.parse.urlsplit(self.path)
        if not self._authorized(parsed.query):
            self._send_json(401, {"error": "unauthorized",
                                  "detail": "需要 token：请求头 X-Tuxmend-Token 或地址后加 ?token=..."})
            return
        if not self._host_ok():
            self._send_json(403, {"error": "forbidden", "detail": "Host 校验失败"})
            return
        try:
            path = parsed.path
            query = urllib.parse.parse_qs(parsed.query)
            if path == "/":
                doc = _web_doctor_cached(self.server)
                for ch in doc.get("checks") or []:
                    action = _web_safe_actions_for_check(ch)
                    if action:
                        ch["web_action"] = action
                    ch["issue_tag"] = classify_doctor_check(ch).get("tag")
                mon = monitor()
                ports = mon.get("listening") or listening_ports()
                self._send(200, _web_render_home(doc, mon, ports, self._session()),
                           "text/html; charset=utf-8")
            elif path == "/api/session":
                sess = self._session()
                self._send_json(200, sess)
            elif path == "/api/doctor":
                refresh = (query.get("refresh") or ["0"])[0] in ("1", "true", "yes")
                doc = _web_doctor_cached(self.server, refresh=refresh)
                for ch in doc.get("checks") or []:
                    action = _web_safe_actions_for_check(ch)
                    if action:
                        ch["web_action"] = action
                    ch["issue_tag"] = classify_doctor_check(ch).get("tag")
                self._send_json(200, doc)
            elif path == "/api/monitor":
                self._send_json(200, monitor())
            elif path == "/api/ports":
                report = ports_report()
                report["ports"] = report.get("listening") or []
                report["count"] = report.get("listening_count") or 0
                fw = next((i for i in (audit().get("items") or [])
                           if "防火墙" in str(i.get("item") or "")), None)
                report["firewall"] = fw
                self._send_json(200, report)
            elif path == "/api/audit":
                self._send_json(200, audit())
            elif path == "/api/clean":
                plan = do_clean(apply=False)
                plan["reclaimable_human"] = human(plan.get("reclaimable_estimate") or 0)
                self._send_json(200, plan)
            elif path == "/api/update":
                self._send_json(200, do_update(apply=False))
            elif path == "/api/optimize":
                self._send_json(200, do_optimize(apply=False))
            elif path == "/api/startup":
                self._send_json(200, do_startup("status"))
            elif path == "/api/fleet":
                self._send_json(200, {"hosts": fleet_list()})
            elif path == "/api/logins":
                self._send_json(200, logins_report())
            elif path == "/api/audit-log":
                self._send_json(200, {"items": read_audit_log()})
            elif path == "/api/notify":
                self._send_json(200, {"config": notify_redact(notify_load())})
            elif path == "/api/settings":
                self._send_json(200, settings_report())
            elif path == "/api/mirror":
                do_test = (query.get("test") or ["0"])[0] in ("1", "true", "yes")
                self._send_json(200, mirror_test() if do_test else
                                {"family": detect_mirror_family(),
                                 "mirrors": list(MIRROR_NAMES)})
            elif path == "/api/ssh/status":
                user = (query.get("user") or [None])[0]
                self._send_json(200, ssh_status(user=user))
            elif path == "/api/ssh/keys":
                user = (query.get("user") or [None])[0]
                st = ssh_status(user=user)
                self._send_json(200, {"user": st.get("user"), "keys": st.get("keys") or [],
                                      "permissions": st.get("permissions")})
            elif path == "/api/security/status":
                self._send_json(200, security_status())
            elif path == "/api/forward":
                self._send_json(200, forward_status())
            elif path == "/api/swap":
                self._send_json(200, swap_status())
            elif path.startswith("/api/ssh/") or path.startswith("/api/security/"):
                self._send_json(405, {"error": "method_not_allowed",
                                      "detail": "写操作请用 POST"},
                                extra_headers={"Allow": "POST"})
            else:
                self._send_json(404, {"error": "not_found", "routes": list(_WEB_ROUTES)})
        except Exception:  # noqa: BLE001
            self._send_json(500, {"error": "internal_error",
                                  "detail": "面板内部错误，请在终端跑 tuxmend doctor 看详情"})

    def _reject_write(self):
        if getattr(self.server, "tuxmend_readonly", False):
            self._send_json(405, {"error": "method_not_allowed",
                                  "detail": "当前是 --readonly 只读模式"},
                            extra_headers={"Allow": "GET"})
            return True
        return False

    def do_POST(self):
        parsed = urllib.parse.urlsplit(self.path)
        if not self._authorized(parsed.query):
            self._send_json(401, {"error": "unauthorized", "detail": "需要 token"})
            return
        if self._reject_write():
            return
        if not self._host_ok() or not self._origin_ok() or not self._csrf_ok():
            self._send_json(403, {"error": "forbidden",
                                  "detail": "写操作需要同源 Origin/Host 和 CSRF token"})
            return
        try:
            body = self._read_json()
            if parsed.path in (
                "/api/ssh/add-key", "/api/ssh/remove-key", "/api/ssh/harden",
                "/api/ssh/restore", "/api/security/net", "/api/security/fail2ban",
                "/api/security/auto-updates", "/api/forward", "/api/swap",
            ):
                apply = bool(body.get("apply"))
                if apply and os.geteuid() != 0:
                    self._send_json(403, {"error": "need_root",
                                          "detail": "写操作需要 root：请用 sudo tuxmend web 重新打开面板"})
                    return
                if parsed.path == "/api/ssh/add-key":
                    result = ssh_key_add(body.get("pubkey"), user=body.get("user"), apply=apply)
                elif parsed.path == "/api/ssh/remove-key":
                    result = ssh_key_remove(body.get("selector"), user=body.get("user"),
                                            force=bool(body.get("force")), apply=apply)
                elif parsed.path == "/api/ssh/harden":
                    result = ssh_harden(
                        port=body.get("port"),
                        password_auth=body.get("password_auth"),
                        permit_root_login=body.get("permit_root_login"),
                        pubkey_auth=body.get("pubkey_auth"),
                        permit_empty_passwords=body.get("permit_empty_passwords"),
                        max_auth_tries=body.get("max_auth_tries"),
                        x11_forwarding=body.get("x11_forwarding"),
                        login_grace_time=body.get("login_grace_time"),
                        open_firewall=body.get("open_firewall"),
                        user=body.get("user"), force=bool(body.get("force")),
                        apply=apply)
                elif parsed.path == "/api/ssh/restore":
                    result = ssh_restore(backup_id=body.get("backup"), apply=apply)
                elif parsed.path == "/api/security/net":
                    result = security_harden_network(apply=apply, restore=bool(body.get("restore")))
                elif parsed.path == "/api/security/fail2ban":
                    result = security_enable_fail2ban(apply=apply)
                elif parsed.path == "/api/security/auto-updates":
                    result = security_enable_auto_updates(apply=apply)
                elif parsed.path == "/api/forward":
                    result = do_forward(ipv4=body.get("ipv4"), ipv6=body.get("ipv6"), apply=apply)
                else:
                    result = do_swap(body.get("action") or "status", size=body.get("size"),
                                     apply=apply)
                append_audit_log(parsed.path, "apply" if apply else "preview",
                                 not result.get("error"), result.get("error") or "ok")
                if apply:
                    self.server.tuxmend_doctor_cache = {"expires": 0.0, "data": None}
                self._send_json(200, result)
                return
            if parsed.path == "/api/preview":
                action = body.get("action")
                params = body.get("params") if isinstance(body.get("params"), dict) else {}
                preview = _web_preview_action(action, params)
                confirm_id = secrets.token_urlsafe(18)
                ticket = {"action": action, "params": params,
                          "expires": time.time() + _WEB_CONFIRM_TTL}
                with self.server.tuxmend_confirm_lock:
                    self.server.tuxmend_confirms[confirm_id] = ticket
                preview["confirm_id"] = confirm_id
                preview["needs_root"] = preview.get("needs_root") and os.geteuid() != 0
                if preview.get("needs_root"):
                    preview["root_hint"] = "当前不是 root，确认后也无法真正执行。请用 sudo tuxmend web"
                append_audit_log(action, "preview", True, preview.get("title") or action)
                self._send_json(200, preview)
                return
            if parsed.path == "/api/apply":
                confirm_id = str(body.get("confirm_id") or "")
                with self.server.tuxmend_confirm_lock:
                    ticket = self.server.tuxmend_confirms.pop(confirm_id, None)
                if not ticket or ticket["expires"] < time.time():
                    self._send_json(400, {"error": "invalid_confirm",
                                          "detail": "确认票无效或已过期，请重新预览"})
                    return
                action = ticket["action"]
                if action not in _WEB_USER_ACTIONS and os.geteuid() != 0:
                    append_audit_log(action, "apply", False, "非 root，拒绝执行")
                    self._send_json(403, {"error": "need_root",
                                          "detail": "写操作需要 root：请用 sudo tuxmend web 重新打开面板"})
                    return
                result = _web_apply_action(action, ticket.get("params") or {})
                ok = not result.get("error") and result.get("applied", True) is not False
                if action in ("fleet_check", "notify_test"):
                    ok = not result.get("error")
                append_audit_log(action, "apply", ok,
                                 result.get("error") or result.get("hint") or "已执行")
                self.server.tuxmend_doctor_cache = {"expires": 0.0, "data": None}
                self._send_json(200, {"ok": ok, "action": action, "result": result})
                return
            self._send_json(404, {"error": "not_found"})
        except ValueError as e:
            self._send_json(400, {"error": "bad_request", "detail": str(e)})
        except Exception:  # noqa: BLE001
            self._send_json(500, {"error": "internal_error",
                                  "detail": "面板内部错误，请在终端查看详情"})

    def _method_not_allowed(self, head_only=False):
        self._send_json(405, {"error": "method_not_allowed",
                              "detail": "不支持该方法"},
                        extra_headers={"Allow": "GET, POST"}, head_only=head_only)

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


def make_web_server(host, port, token=None, readonly=False, allow_remote=False):
    if not isinstance(port, int) or isinstance(port, bool) or not 0 <= port <= 65535:
        raise ValueError(f"端口必须是 0-65535 的整数，收到：{port!r}")
    if token is not None and not isinstance(token, str):
        raise ValueError("token 必须是字符串或 None")
    host = "" if host is None else str(host)
    if host.lower() == "localhost":
        host = "127.0.0.1"  # 不通过可能被重定向的主机名解析绑定
    local = _web_is_loopback(host)
    if not local and not allow_remote:
        raise ValueError("非回环监听需显式 --allow-remote，建议使用 SSH 隧道")
    token = token or None
    generated = False
    token_path = None
    if token is None:
        token, generated, token_path = load_or_create_web_token()
    try:
        server = _TuxmendHTTPServer((host, port), _TuxmendWebHandler)
    except OSError as e:
        raise OSError(
            f"无法绑定 {host or '0.0.0.0'}:{port}（{e.strerror or e}）。"
            "常见原因：端口已被占用、绑定地址不存在、或 1024 以下端口需要 root。"
            "换个端口再试，如 --port 8765；只想本机看就绑 127.0.0.1。"
        ) from e
    if local and not _web_is_loopback(server.server_address[0]):
        server.server_close()
        raise ValueError("实际监听地址不是回环地址，拒绝启动")
    server.tuxmend_token = token
    server.tuxmend_token_generated = generated
    server.tuxmend_token_path = token_path
    server.tuxmend_readonly = bool(readonly)
    server.tuxmend_csrf = secrets.token_urlsafe(24)
    server.tuxmend_doctor_cache = {"expires": 0.0, "data": None}
    server.tuxmend_doctor_lock = threading.Lock()
    server.tuxmend_confirms = {}
    server.tuxmend_confirm_lock = threading.Lock()
    return server


def do_web(host, port, token=None, readonly=False, show_token=False, allow_remote=False):
    if show_token:
        value, info = show_web_token()
        if not value:
            print(info, file=sys.stderr)
            return 1
        print(value)
        print(f"（来自 {info}，权限应为 0600；不要外发）")
        return 0
    try:
        server = make_web_server(host, port, token, readonly=readonly, allow_remote=allow_remote)
    except (OSError, ValueError) as e:
        print(f"启动失败：{e}", file=sys.stderr)
        return 1
    actual_port = server.server_address[1]
    display_host = server.server_address[0]
    if not _web_is_loopback(display_host):
        print("警告：远程面板使用明文 HTTP，请通过可信内网或 HTTPS 反代访问。", file=sys.stderr)
    if token:
        print("提示：--token 在进程参数中可见，建议使用自动生成的 0600 文件。", file=sys.stderr)
    url_host = f"[{display_host}]" if ":" in display_host else display_host
    url = f"http://{url_host}:{actual_port}/"
    if sys.stdout.isatty() and sys.stdin.isatty():
        url += "?token=" + urllib.parse.quote(server.tuxmend_token, safe="")
    print(f"面板地址：{url}")
    if server.tuxmend_token_path:
        print(f"token 文件：{server.tuxmend_token_path}（0600，可用 tuxmend web --show-token 再看）")
    print("只读模式，不执行写操作。" if readonly else
          "写操作需两步确认。非 root 只能预览，执行请用 sudo tuxmend web。")
    print("Ctrl-C 停止。")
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
JOURNALD_FILE = Path("/etc/systemd/journald.conf.d/99-tuxmend.conf")
SWAP_FILE = Path("/swapfile")
SWAP_MARKER = "# tuxmend-swap"
UNIT_DIR = Path("/etc/systemd/system")
UNIT_NAMES = ("tuxmend-web.service", "tuxmend-doctor.service",
              "tuxmend-doctor.timer")
AUTO_UPDATE_UNITS = ("tuxmend-update.timer", "tuxmend-update.service")
_ONESHOT_UNITS = ("tuxmend-doctor.service", "tuxmend-update.service")
MANAGED_MARKER = "# Managed by tuxmend"
# optimize 允许改的 sysctl 白名单（key -> 目标值），不接受用户输入
OPTIMIZE_SYSCTL = {
    "vm.swappiness": "10",
    "net.core.somaxconn": "65535",
    "net.core.netdev_max_backlog": "16384",
    "net.ipv4.tcp_max_syn_backlog": "8192",
    "net.ipv4.ip_local_port_range": "1024 65535",
    "net.ipv4.tcp_tw_reuse": "1",
    "net.ipv4.tcp_congestion_control": "bbr",
    "net.core.default_qdisc": "fq",
    "fs.file-max": "1048576",
    "net.ipv4.tcp_fastopen": "3",
}
OPTIMIZE_IDS = ("swappiness", "somaxconn", "bbr", "fstrim",
                "journald", "filemax", "nofile", "swap")
CONN_SYSCTL_IDS = (
    "net.core.somaxconn",
    "net.core.netdev_max_backlog",
    "net.ipv4.tcp_max_syn_backlog",
    "net.ipv4.ip_local_port_range",
    "net.ipv4.tcp_tw_reuse",
)


def _systemd_running():
    return which("systemctl") and Path("/run/systemd/system").is_dir()


def _read_sysctl(key):
    try:
        return Path("/proc/sys", *key.split(".")).read_text().strip()
    except OSError:
        return None


def _user_state_dir():
    return Path.home() / ".config" / "tuxmend"


def _state_dir_for_read(state_dir=None):
    """读状态：显式目录优先；普通用户读不了 root 的 /var/lib/tuxmend 时回退到用户目录。"""
    if state_dir:
        return Path(state_dir)
    if os.geteuid() == 0:
        return STATE_DIR
    sys_dir = STATE_DIR
    try:
        if sys_dir.is_dir() and os.access(sys_dir, os.R_OK | os.X_OK):
            state = sys_dir / "state.json"
            if not state.exists() or os.access(state, os.R_OK):
                return sys_dir
    except OSError:
        pass
    return _user_state_dir()


def _state_load(state_dir=None):
    """状态文件不存在或无权读取时返回 {}；存在但损坏抛 ValueError（不能当空状态覆盖原记录）。"""
    d = _state_dir_for_read(state_dir)
    p = d / "state.json"
    try:
        if not p.exists():
            return {}
        raw = p.read_text()
    except PermissionError:
        return {}
    except OSError as e:
        if getattr(e, "errno", None) in (1, 13):
            return {}
        raise ValueError(f"状态文件 {p} 损坏或读不了：{e}；拒绝继续，防覆盖恢复记录") from e
    try:
        data = json.loads(raw)
    except ValueError as e:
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


def _root_fs_type(path="/"):
    try:
        for line in Path("/proc/mounts").read_text().splitlines():
            parts = line.split()
            if len(parts) >= 3 and parts[1] == path:
                return parts[2]
    except OSError:
        pass
    return None


def _virt_kind():
    """检测容器/虚拟化类型。OpenVZ/LXC 等通常不能建常规 swapfile。"""
    if Path("/proc/vz").exists() and not Path("/proc/bc").exists():
        return "openvz"
    if Path("/.dockerenv").exists():
        return "docker"
    try:
        cgroup = Path("/proc/1/cgroup").read_text(errors="ignore").lower()
    except OSError:
        cgroup = ""
    if "lxc" in cgroup:
        return "lxc"
    if "docker" in cgroup or "containerd" in cgroup:
        return "docker"
    if which("systemd-detect-virt"):
        code, out, _ = run(["systemd-detect-virt"], timeout=5)
        kind = (out or "").strip().lower()
        if kind and kind != "none":
            return kind
    return None


def _swap_blockers():
    blockers = []
    virt = _virt_kind()
    if virt in ("openvz", "lxc", "lxc-libvirt", "docker", "podman",
                "systemd-nspawn", "container-other", "wsl"):
        blockers.append(f"当前是 {virt} 容器/虚拟化环境，通常不能创建常规 swapfile，已拒绝")
    fstype = (_root_fs_type("/") or "").lower()
    if fstype in ("btrfs", "zfs", "overlay", "overlayfs", "tmpfs"):
        blockers.append(f"根文件系统是 {fstype}，不支持常规 swapfile，已拒绝")
    return blockers


def _swap_present():
    try:
        text = Path("/proc/swaps").read_text()
    except OSError:
        return False
    lines = [l for l in text.splitlines()[1:] if l.strip()]
    return bool(lines)


def _tuxmend_swap_info(swap_path=None, fstab=None, state_dir=None):
    path = Path(swap_path or SWAP_FILE)
    fstab_path = Path(fstab or "/etc/fstab")
    marked = False
    try:
        if fstab_path.is_file() and not fstab_path.is_symlink():
            marked = any(_swap_line(line, path) for line in
                         fstab_path.read_text(errors="ignore").splitlines())
    except OSError:
        marked = False
    try:
        state = _state_load(state_dir)
    except (ValueError, OSError):
        state = {}
    recorded = (state.get("swapfile") or {}) if isinstance(state.get("swapfile"), dict) else {}
    pending = recorded.get("pending") and "inode" in recorded
    ours = bool((marked or pending) and recorded.get("created_by_tuxmend")
                and str(recorded.get("path") or path) == str(path))
    return {"path": str(path), "marked": marked, "ours": ours,
            "exists": path.exists()}


def optimize_report(journald_file=None, swap_path=None, fstab=None, state_dir=None):
    """只读优化体检：每项给现状/建议/风险，apply 只执行标了 action 的可逆项。"""
    items = []

    def add(name, current, recommended, status, detail, action=None, item_id=None,
            plain=None):
        items.append({"name": name, "id": item_id, "current": current,
                      "recommended": recommended, "status": status,
                      "detail": detail, "action": action,
                      "plain": plain or detail})

    swap = _read_sysctl("vm.swappiness")
    if swap is None:
        add("vm.swappiness", None, "10", "info", "读不到，跳过", item_id="swappiness")
    elif swap.isdigit() and int(swap) <= 10:
        add("vm.swappiness", swap, "≤10", "ok", "已较低，内存够时少用 swap",
            item_id="swappiness",
            plain="让系统少把内存数据换到硬盘。内存够用时机器更跟手。")
    else:
        add("vm.swappiness", swap, "10", "suggest",
            "VPS/服务器建议调低，减少 swap 抖动（桌面机可不改）",
            "sysctl:vm.swappiness", item_id="swappiness",
            plain="内存紧张时少用硬盘当内存，减少卡顿。适合 VPS/服务器。")

    conn_now = {k: _read_sysctl(k) for k in CONN_SYSCTL_IDS}
    conn_need = []
    conn_ok = True
    somax = conn_now.get("net.core.somaxconn")
    if all(v is None for v in conn_now.values()):
        add("最大连接数", None, "somaxconn=65535", "info", "读不到，跳过",
            item_id="somaxconn")
    else:
        for key, want in ((k, OPTIMIZE_SYSCTL[k]) for k in CONN_SYSCTL_IDS):
            cur = conn_now.get(key)
            if cur is None:
                continue
            if key == "net.ipv4.ip_local_port_range":
                parts = cur.split()
                if len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit():
                    if int(parts[0]) > 1024 or int(parts[1]) < 65535:
                        conn_need.append(key)
                        conn_ok = False
                else:
                    conn_need.append(key)
                    conn_ok = False
            elif key == "net.ipv4.tcp_tw_reuse":
                if cur != "1":
                    conn_need.append(key)
                    conn_ok = False
            elif cur.isdigit() and want.isdigit():
                if int(cur) < int(want):
                    conn_need.append(key)
                    conn_ok = False
            elif cur != want:
                conn_need.append(key)
                conn_ok = False
        current_txt = "；".join(f"{k.split('.')[-1]}={conn_now.get(k)}" for k in CONN_SYSCTL_IDS)
        if conn_ok:
            add("最大连接数", current_txt, "已达标，保持原值不变", "ok",
                "连接队列/端口范围已达标，高于目标的现有值保持不变",
                item_id="somaxconn")
        else:
            add("最大连接数", current_txt, "somaxconn=65535 backlog=16384 syn=8192",
                "suggest",
                "只上调低于目标的项：somaxconn 65535、netdev_max_backlog 16384、"
                "tcp_max_syn_backlog 8192、ip_local_port_range 1024 65535、tcp_tw_reuse 1",
                "sysctl:net.core.somaxconn", item_id="somaxconn",
                plain="高并发时少丢连接、端口更够用。已高于目标的值不会被调低。")

    cc = _read_sysctl("net.ipv4.tcp_congestion_control")
    avail = (_read_sysctl("net.ipv4.tcp_available_congestion_control") or "").split()
    qdisc = _read_sysctl("net.core.default_qdisc")
    if cc == "bbr":
        add("TCP 拥塞控制", cc, "bbr", "ok", f"已是 BBR（qdisc={qdisc}）",
            item_id="bbr")
    elif "bbr" in avail:
        add("TCP 拥塞控制", cc, "bbr", "suggest",
            "内核支持 BBR，弱网/跨洋链路吞吐更好；同时 qdisc 设 fq",
            "sysctl:net.ipv4.tcp_congestion_control", item_id="bbr",
            plain="弱网或跨洋访问时下载更稳更快。内核支持才会改。")
    elif _bbr_module_loadable():
        add("TCP 拥塞控制", cc, "bbr", "suggest",
            "内核尚未加载 tcp_bbr，apply 时会自动 modprobe 并写入 modules-load.d",
            "sysctl:net.ipv4.tcp_congestion_control", item_id="bbr",
            plain="弱网或跨洋访问时下载更稳更快。会自动加载 tcp_bbr 模块。")
    else:
        add("TCP 拥塞控制", cc, "bbr", "info",
            "内核无法加载 tcp_bbr 模块，跳过 BBR",
            item_id="bbr")

    if not _systemd_running():
        add("fstrim.timer（SSD 定期 TRIM）", None, "enabled", "info",
            "非 systemd 环境，跳过", item_id="fstrim")
    else:
        code, out, _ = run(["systemctl", "is-enabled", "fstrim.timer"])
        state = out or "unknown"
        if state == "enabled":
            add("fstrim.timer（SSD 定期 TRIM）", state, "enabled", "ok",
                "已开启，SSD 定期回收", item_id="fstrim")
        elif run(["systemctl", "cat", "fstrim.timer"])[0] == 0:
            add("fstrim.timer（SSD 定期 TRIM）", state, "enabled", "suggest",
                "有 fstrim 但没开定时器，SSD 建议开启（机械盘无害）",
                "fstrim", item_id="fstrim",
                plain="SSD 定期回收空闲块，长期用更不容易变慢。")
        else:
            add("fstrim.timer（SSD 定期 TRIM）", state, "enabled", "info",
                "系统无 fstrim.timer，跳过", item_id="fstrim")

    jpath = Path(journald_file or JOURNALD_FILE)
    journal_cur = None
    if jpath.exists() and not jpath.is_symlink():
        try:
            journal_cur = jpath.read_text(errors="ignore")
        except OSError:
            journal_cur = None
    if not _systemd_running():
        add("journald 日志上限", None, "SystemMaxUse=200M", "info",
            "非 systemd 环境，跳过", item_id="journald")
    elif journal_cur and "SystemMaxUse=200M" in journal_cur and MANAGED_MARKER in journal_cur:
        add("journald 日志上限", "200M", "200M", "ok",
            "已限制 journald 体积，防止小盘被日志撑满", item_id="journald")
    else:
        add("journald 日志上限", journal_cur and "已有配置" or "未限制",
            "SystemMaxUse=200M", "suggest",
            "写入 journald drop-in，把系统日志上限设为 200M，可还原删除",
            "journald", item_id="journald",
            plain="防止系统日志把小硬盘写满。适合磁盘不大的 VPS。")

    filemax = _read_sysctl("fs.file-max")
    fastopen = _read_sysctl("net.ipv4.tcp_fastopen")
    filemax_ok = bool(filemax and filemax.isdigit() and int(filemax) >= 1048576)
    fastopen_ok = bool(fastopen and fastopen.isdigit() and int(fastopen) >= 3)
    if filemax is None and fastopen is None:
        add("文件描述符与网络", None, "file-max=1048576 tcp_fastopen=3", "info",
            "读不到，跳过", item_id="filemax")
    elif filemax_ok and fastopen_ok:
        add("文件描述符与网络", f"file-max={filemax} fastopen={fastopen}",
            "已达标，保持原值不变", "ok",
            "fs.file-max 已达标，保持原值不变；TCP Fast Open 已够用",
            item_id="filemax")
    else:
        current_bits = []
        target_bits = []
        if filemax_ok:
            current_bits.append("fs.file-max 已达标，保持原值不变")
        elif filemax is not None:
            current_bits.append(f"fs.file-max：{filemax}")
            target_bits.append("fs.file-max：1048576")
        if fastopen_ok:
            current_bits.append("tcp_fastopen 已达标，保持原值不变")
        elif fastopen is not None:
            current_bits.append(f"tcp_fastopen：{fastopen}")
            target_bits.append("tcp_fastopen：3")
        add("文件描述符与网络",
            "；".join(current_bits) or f"tcp_fastopen：{fastopen}",
            "；".join(target_bits) or "仅调整未达标项",
            "suggest",
            "只改尚未达标的项；已达标的 fs.file-max 保持原值不变",
            "sysctl:fs.file-max", item_id="filemax",
            plain="网站或数据库同时连接多时更不容易报“打开文件过多”。可还原。")

    limits_ok = False
    systemd_nofile_ok = not _systemd_running()
    try:
        if NOFILE_LIMITS_FILE.is_file() and not NOFILE_LIMITS_FILE.is_symlink():
            txt = NOFILE_LIMITS_FILE.read_text(errors="ignore")
            limits_ok = MANAGED_MARKER in txt and "1048576" in txt
    except OSError:
        limits_ok = False
    if _systemd_running():
        try:
            if NOFILE_SYSTEMD_FILE.is_file() and not NOFILE_SYSTEMD_FILE.is_symlink():
                txt = NOFILE_SYSTEMD_FILE.read_text(errors="ignore")
                systemd_nofile_ok = MANAGED_MARKER in txt and "DefaultLimitNOFILE=1048576" in txt
        except OSError:
            systemd_nofile_ok = False
    if limits_ok and systemd_nofile_ok:
        add("进程打开文件上限 nofile", "1048576", "已达标，保持原值不变", "ok",
            "limits.d 与 systemd DefaultLimitNOFILE 已放到 1048576",
            item_id="nofile")
    else:
        add("进程打开文件上限 nofile",
            "未放到 1048576", "1048576", "suggest",
            "写入 limits.d 与 systemd system.conf.d，让服务真正继承更高 nofile",
            "nofile", item_id="nofile",
            plain="数据库、反向代理、面板同时开很多文件时更不容易报错。可还原。")

    mem = mem_info()
    total = mem.get("total") or 0
    swapinfo = _tuxmend_swap_info(swap_path, fstab, state_dir)
    blockers = _swap_blockers()
    small = total and total <= 2 * 1024 ** 3
    if swapinfo["ours"]:
        add("小内存 Swap 保护", swapinfo["path"], "可移除 tuxmend swap", "ok",
            "已有 tuxmend 创建的 swapfile", item_id="swap",
            plain="小内存机器已经加了应急 swap。卸载或还原时只删这份。")
    elif _swap_present():
        add("小内存 Swap 保护", "已有 Swap", "保持现状", "ok",
            "系统已有 Swap，不重复创建", item_id="swap")
    elif blockers:
        add("小内存 Swap 保护", "无 Swap", "不创建", "info",
            "；".join(blockers), item_id="swap",
            plain="这台机器的环境不适合建 swapfile，tuxmend 不会硬建。")
    elif small:
        size = "1G" if total <= 1 * 1024 ** 3 else "2G"
        add("小内存 Swap 保护", "无 Swap", size, "suggest",
            f"内存 {human(total)} 且没有 Swap，建议创建 {size} swapfile（0600）",
            "swap", item_id="swap",
            plain="内存很小又没有应急空间时，避免程序突然被系统杀掉。")
    else:
        add("Swap 管理", human(total) if total else "未知", "按需手动创建", "info",
            "内存大于 2G 不自动建 Swap；需要时用 tmd swap create --size 2G --apply",
            item_id="swap")

    add("日志/缓存占用", None, None, "info",
        "不在 optimize 里删东西；看占用跑 disk，清缓存跑 clean（dry-run 先看）")
    add("不碰的项", None, None, "info",
        "CPU 调速、透明大页、fstab noatime、内核参数大调：收益因机而异、"
        "改错代价大，tuxmend 不自动动")
    return {"items": items,
            "suggestions": [i for i in items if i["status"] == "suggest"]}


def _parse_optimize_only(only):
    if only is None or only == "":
        return None
    if isinstance(only, (list, tuple, set)):
        items = [str(x).strip() for x in only if str(x).strip()]
    else:
        items = [x.strip() for x in str(only).split(",") if x.strip()]
    bad = [x for x in items if x not in OPTIMIZE_IDS]
    if bad:
        raise ValueError(f"未知优化项 {bad}，可选：{', '.join(OPTIMIZE_IDS)}")
    return items


def do_optimize(apply=False, sysctl_file=None, state_dir=None, only=None,
                journald_file=None, swap_path=None, fstab=None, swap_size=None):
    try:
        only_ids = _parse_optimize_only(only)
    except ValueError as e:
        return {"report": optimize_report(journald_file, swap_path, fstab, state_dir),
                "applied": False, "results": [], "error": str(e),
                "sysctl_file": str(sysctl_file or SYSCTL_FILE)}
    report = optimize_report(journald_file, swap_path, fstab, state_dir)
    result = {"report": report, "applied": False, "results": [],
              "error": None, "sysctl_file": str(sysctl_file or SYSCTL_FILE),
              "only": only_ids}
    todo = report["suggestions"]
    if only_ids is not None:
        todo = [i for i in todo if i.get("id") in only_ids]
        report = dict(report)
        report["suggestions"] = todo
        result["report"] = report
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
            if key == "fs.file-max":
                cur_fm = _read_sysctl("fs.file-max")
                if not (cur_fm and cur_fm.isdigit() and int(cur_fm) >= 1048576):
                    sysctl_todo["fs.file-max"] = OPTIMIZE_SYSCTL["fs.file-max"]
                fo = _read_sysctl("net.ipv4.tcp_fastopen")
                if not (fo and fo.isdigit() and int(fo) >= 3):
                    sysctl_todo["net.ipv4.tcp_fastopen"] = OPTIMIZE_SYSCTL["net.ipv4.tcp_fastopen"]
            elif key == "net.core.somaxconn":
                for ck in CONN_SYSCTL_IDS:
                    cur = _read_sysctl(ck)
                    want = OPTIMIZE_SYSCTL[ck]
                    if cur is None:
                        continue
                    raise_it = False
                    if ck == "net.ipv4.ip_local_port_range":
                        parts = cur.split()
                        raise_it = not (len(parts) == 2 and parts[0].isdigit()
                                        and parts[1].isdigit()
                                        and int(parts[0]) <= 1024
                                        and int(parts[1]) >= 65535)
                    elif ck == "net.ipv4.tcp_tw_reuse":
                        raise_it = cur != "1"
                    elif cur.isdigit() and want.isdigit():
                        raise_it = int(cur) < int(want)
                    else:
                        raise_it = cur != want
                    if raise_it:
                        sysctl_todo[ck] = want
            else:
                sysctl_todo[key] = OPTIMIZE_SYSCTL[key]
            if key == "net.ipv4.tcp_congestion_control":
                sysctl_todo["net.core.default_qdisc"] = "fq"
    bbr_needed = any(i.get("id") == "bbr" for i in todo)
    if bbr_needed:
        avail_now = (_read_sysctl("net.ipv4.tcp_available_congestion_control") or "").split()
        if "bbr" not in avail_now:
            if not _bbr_module_loadable():
                result["error"] = "内核无法加载 tcp_bbr，已跳过 BBR"
                todo = [i for i in todo if i.get("id") != "bbr"]
                sysctl_todo.pop("net.ipv4.tcp_congestion_control", None)
                sysctl_todo.pop("net.core.default_qdisc", None)
                bbr_needed = False
            else:
                code, out, err = run(["modprobe", "tcp_bbr"], timeout=15)
                result["results"].append({"step": "modprobe tcp_bbr", "code": code,
                                          "output": (out or err)[-200:] or "已加载"})
                if code != 0:
                    result["error"] = "modprobe tcp_bbr 失败"
                    return result
        if bbr_needed:
            try:
                BBR_MODULES_FILE.parent.mkdir(parents=True, exist_ok=True)
                if BBR_MODULES_FILE.exists() and BBR_MODULES_FILE.is_symlink():
                    result["error"] = f"{BBR_MODULES_FILE} 是符号链接，拒绝写入"
                    return result
                if (not BBR_MODULES_FILE.exists()
                        or MANAGED_MARKER in BBR_MODULES_FILE.read_text(errors="ignore")):
                    _atomic_write(BBR_MODULES_FILE,
                                  MANAGED_MARKER + "\ntcp_bbr\n", mode=0o644)
                    state["bbr_modules_written"] = True
                    result["results"].append({"step": f"写 {BBR_MODULES_FILE}",
                                              "code": 0, "output": "tcp_bbr"})
                else:
                    result["results"].append({"step": f"写 {BBR_MODULES_FILE}",
                                              "code": 1,
                                              "output": "已存在且不是 tuxmend 管理的，未覆盖"})
            except OSError as e:
                result["error"] = f"写 BBR 模块文件失败：{e}"
                return result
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

    for item in todo:
        if item.get("action") == "journald":
            jpath = Path(journald_file or JOURNALD_FILE)
            if jpath.is_symlink():
                result["error"] = f"{jpath} 是符号链接，拒绝写入"
                return result
            if jpath.exists() and MANAGED_MARKER not in jpath.read_text(errors="ignore"):
                result["error"] = f"{jpath} 已存在且不是 tuxmend 管理的，拒绝覆盖"
                return result
            try:
                jpath.parent.mkdir(parents=True, exist_ok=True)
                if jpath.exists():
                    backup_file(str(jpath))
                _atomic_write(jpath, MANAGED_MARKER + "\n[Journal]\nSystemMaxUse=200M\n",
                              mode=0o644)
                state["journald_written_by_tuxmend"] = True
                if _systemd_running():
                    run(["systemctl", "restart", "systemd-journald"], timeout=30)
                result["results"].append({"step": f"写 {jpath}", "code": 0,
                                          "output": "SystemMaxUse=200M"})
            except OSError as e:
                result["error"] = f"写 journald 配置失败：{e}"
                return result
        if item.get("action") == "nofile":
            limits_text = (MANAGED_MARKER + " nofile\n"
                           "* soft nofile 1048576\n"
                           "* hard nofile 1048576\n"
                           "root soft nofile 1048576\n"
                           "root hard nofile 1048576\n")
            systemd_text = (MANAGED_MARKER + " nofile\n"
                            "[Manager]\nDefaultLimitNOFILE=1048576\n")
            try:
                for path, text in ((NOFILE_LIMITS_FILE, limits_text),
                                   (NOFILE_SYSTEMD_FILE, systemd_text)):
                    if path == NOFILE_SYSTEMD_FILE and not _systemd_running():
                        continue
                    if path.is_symlink():
                        result["error"] = f"{path} 是符号链接，拒绝写入"
                        return result
                    if path.exists() and MANAGED_MARKER not in path.read_text(errors="ignore"):
                        result["error"] = f"{path} 已存在且不是 tuxmend 管理的，拒绝覆盖"
                        return result
                    path.parent.mkdir(parents=True, exist_ok=True)
                    if path.exists():
                        backup_file(str(path))
                    _atomic_write(path, text, mode=0o644)
                    result["results"].append({"step": f"写 {path}", "code": 0,
                                              "output": "nofile 1048576"})
                state["nofile_written_by_tuxmend"] = True
                if _systemd_running():
                    run(["systemctl", "daemon-reexec"], timeout=30)
            except OSError as e:
                result["error"] = f"写 nofile 配置失败：{e}"
                return result
    try:
        _state_save(state, state_dir)
    except OSError as e:
        result["error"] = f"状态保存失败：{e}（改动已生效，卸载时可能无法自动还原原值）"
        return result
    # 最后创建 swap，共用独占写入、状态持久化和回滚路径。
    for item in todo:
        if item.get("action") != "swap":
            continue
        spath = Path(swap_path or SWAP_FILE)
        try:
            count, size = parse_swap_size(swap_size or item.get("recommended") or "1G")
            error = "；".join(_swap_blockers()) or _swap_space_error(spath, count)
            if error:
                result["error"] = error
                return result
            result["results"].append(_create_swapfile(
                spath, Path(fstab or "/etc/fstab"), count, size, state, state_dir))
        except (OSError, ValueError) as e:
            result["error"] = f"创建 swap 失败：{e}"
            return result
    result["applied"] = result["error"] is None
    return result


def print_optimize(r):
    mark = {"ok": "✓", "suggest": "→", "info": "i"}
    for i in r["report"]["items"]:
        cur = f" 现={i['current']}" if i["current"] is not None else ""
        rec = f" 建议={i['recommended']}" if i["recommended"] else ""
        ident = f"{i['id']}: " if i.get("id") else ""
        print(f"[{mark.get(i['status'], '?')}] {ident}{i['name']}{cur}{rec}：{i['detail']}")
        if i.get("plain") and i.get("plain") != i.get("detail"):
            print(f"    {i['plain']}")
    if r.get("error"):
        print(r["error"])
    elif not r["applied"]:
        n = len(r["report"]["suggestions"])
        print(f"dry-run，未执行。{n} 项可优化，确认后：sudo tuxmend optimize --apply"
              "（可加 --only swappiness,journald；改前记原值，--restore 还原）" if n else "没有可优化项。")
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
            st = item.lstat()
            if stat.S_ISLNK(st.st_mode):
                raise ValueError(f"{item} 是符号链接，拒绝用作 root 服务入口")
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
            "Description=tuxmend 安全操作面板（仅本机）\n"
            "After=network.target\n\n[Service]\n"
            f"ExecStart={cmd} web --host 127.0.0.1 --port 8765 --readonly\n"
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
        try:
            managed = _managed_unit_text(p) is not None
        except (OSError, ValueError):
            managed = False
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
            "systemctl enable --now tuxmend-web.service tuxmend-doctor.timer",
            "systemctl restart tuxmend-web.service（升级已有服务时加载只读配置）"]
        result["units"] = contents
        if not apply:
            return result
        if not _systemd_running():
            result["error"] = "这台机器没跑 systemd（容器/WSL？），装不了服务；手动跑 tuxmend web/doctor 即可"
            return result
        if os.geteuid() != 0:
            result["error"] = "需要 root：sudo tuxmend service install --apply"
            return result
        try:
            existing = {name: _managed_unit_text(unit_dir / name) for name in contents}
        except (OSError, ValueError) as e:
            result["error"] = str(e)
            return result
        try:
            for name, text in contents.items():
                p = unit_dir / name
                _atomic_write(p, text, mode=0o644)
        except OSError as e:
            result["error"] = f"写单元文件失败：{e}"
            return result
        commands = [["systemctl", "daemon-reload"],
                    ["systemctl", "enable", "--now", "tuxmend-web.service", "tuxmend-doctor.timer"]]
        if existing["tuxmend-web.service"] is not None:
            commands.append(["systemctl", "restart", "tuxmend-web.service"])
        for cmd in commands:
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


def _remove_service_units(unit_dir=None, names=UNIT_NAMES):
    unit_dir = Path(unit_dir or UNIT_DIR)
    results = []
    units = {}
    running = _systemd_running()
    for name in names:
        p = unit_dir / name
        try:
            text = _managed_unit_text(p)
        except (OSError, ValueError) as e:
            results.append({"step": f"检查 {p}", "code": 1, "output": str(e),
                            "fatal": name in AUTO_UPDATE_UNITS})
            continue
        if text is None:
            results.append({"step": f"删 {p}", "code": 0, "output": "不存在，跳过"})
        else:
            units[name] = text
    if not units or any(r.get("fatal") for r in results):
        return results

    def update_idle():
        # oneshot 在执行期间通常是 activating，不能只看 is-active 的返回码。
        service = AUTO_UPDATE_UNITS[1]
        code, out, err = run(["systemctl", "is-active", service])
        if code == 3 and out in ("inactive", "failed"):
            return True
        if service not in units and code == 4 and out == "unknown":
            return True
        results.append({"step": f"检查 {service}", "code": 1, "fatal": True,
                        "output": f"更新任务仍在运行或状态未知，保留单元：{out or err}"})
        return False

    if running:
        check_update = any(name in units for name in AUTO_UPDATE_UNITS)
        if check_update and not update_idle():
            return results
        for name in units:
            if name in _ONESHOT_UNITS:
                continue
            code, out, err = run(["systemctl", "disable", "--now", name], timeout=60)
            results.append({"step": f"systemctl disable --now {name}", "code": code,
                            "fatal": bool(code), "output": (out or err)[-300:]})
            if code:
                return results
        # 定时器停用前可能又触发了一次更新。
        if check_update and not update_idle():
            return results

    removed = []
    for name, text in units.items():
        p = unit_dir / name
        try:
            if _managed_unit_text(p) != text:
                raise ValueError("单元已改变，拒绝删除")
            p.unlink()
            removed.append(name)
            results.append({"step": f"删 {p}", "code": 0, "output": "已删除"})
        except (OSError, ValueError) as e:
            results.append({"step": f"删 {p}", "code": 1, "fatal": True, "output": str(e)})
            break
    if running and removed:
        code, out, err = run(["systemctl", "daemon-reload"], timeout=60)
        results.append({"step": "systemctl daemon-reload", "code": code,
                        "fatal": bool(code), "output": (out or err)[-300:]})
    if any(r.get("fatal") for r in results):
        # 保留可重试的单元，避免下一次卸载因为文件已消失而跳过 reload。
        for name in removed:
            try:
                with (unit_dir / name).open("x", encoding="utf-8") as f:
                    f.write(units[name])
            except OSError as e:
                results.append({"step": f"恢复 {name}", "code": 1, "fatal": True, "output": str(e)})
    return results


def print_service(r):
    if r.get("status"):
        st = r["status"]
        print(f"systemd：{'在跑' if st['systemd'] else '未运行'}；{st['note']}")
        for u in st["units"]:
            line = f"{u['unit']}：{'已装' if u['installed'] else '未装'}"
            if st.get("systemd"):
                line += f" enabled={u['enabled']} active={u['active']}"
            print(line)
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


def _uninstall_homes(home=None):
    """卸载时要看的家目录：显式 home，否则当前用户，root 时再加上 sudo 原用户。"""
    homes = [Path(home).expanduser()] if home else [Path.home()]
    if not home and os.geteuid() == 0 and os.environ.get("SUDO_USER"):
        user = os.environ["SUDO_USER"]
        if re.fullmatch(r"[a-z_][a-z0-9_-]*", user):
            try:
                import pwd
                homes.append(Path(pwd.getpwnam(user).pw_dir))
            except (KeyError, ImportError):
                pass
    uniq = []
    for h in homes:
        if h not in uniq:
            uniq.append(h)
    return uniq


def _tmd_alias_is_ours(alias, expected_bins):
    """tmd 只有在它是指向 tuxmend 的符号链接时才算本工具的别名。"""
    alias = Path(alias)
    if not alias.is_symlink():
        return False
    try:
        raw = os.readlink(alias)
    except OSError:
        return False
    # 安装脚本写入的相对链接：同目录 tuxmend
    if raw == "tuxmend":
        return True
    expected = []
    for item in expected_bins:
        p = Path(item)
        expected.append(p)
        try:
            expected.append(p.resolve())
        except OSError:
            pass
    raw_path = Path(raw)
    if raw_path.is_absolute():
        for p in expected:
            if raw_path == p:
                return True
            try:
                if raw_path.resolve() == Path(p).resolve():
                    return True
            except OSError:
                pass
    try:
        resolved = alias.resolve()
    except OSError:
        return False
    sibling = alias.parent / "tuxmend"
    for p in expected + [sibling, Path("/usr/local/bin/tuxmend")]:
        try:
            if resolved == Path(p).resolve() or resolved == Path(p):
                return True
        except OSError:
            if resolved == Path(p):
                return True
    return False


def _tmd_alias_candidates(binary=None, home=None):
    """默认查 /usr/local/bin/tmd 和 ~/.local/bin/tmd；测试传入 binary 时只看同目录，避免误伤真机。"""
    paths = []
    if binary:
        paths.append(Path(binary).parent / "tmd")
        if home:
            paths.append(Path(home).expanduser() / ".local" / "bin" / "tmd")
    else:
        paths.append(Path("/usr/local/bin/tmd"))
        for h in _uninstall_homes(home):
            paths.append(h / ".local" / "bin" / "tmd")
    uniq = []
    for p in paths:
        if p not in uniq:
            uniq.append(p)
    return uniq


def uninstall_plan(keep_config=False, home=None, binary=None, unit_dir=None,
                   sysctl_file=None, state_dir=None, log_file=None):
    unit_dir = Path(unit_dir or UNIT_DIR)
    state_dir = Path(state_dir or STATE_DIR)
    sysctl_file = Path(sysctl_file or SYSCTL_FILE)
    log_file = Path(log_file or "/var/log/tuxmend.log")
    # 只删固定安装路径，不按 PATH 扩大删除范围（防删掉其他安装/包装脚本）
    binaries = [Path(binary) if binary else Path("/usr/local/bin/tuxmend")]
    entries = []
    for name in UNIT_NAMES + AUTO_UPDATE_UNITS:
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
    journald_file = Path(JOURNALD_FILE)
    journald_ours = False
    try:
        journald_ours = (journald_file.exists() and not journald_file.is_symlink()
                         and MANAGED_MARKER in journald_file.read_text(errors="ignore"))
    except OSError:
        pass
    entries.append({"path": str(journald_file), "label": "optimize 的 journald 日志上限 drop-in",
                    "exists": journald_file.exists(), "needs_root": True,
                    "kind": "journald", "ours": journald_ours})
    for extra, label in (
        (SECURITY_SYSCTL_FILE, "内核网络安全 sysctl"),
        (FORWARD_SYSCTL_FILE, "IP 转发 sysctl"),
        (BBR_MODULES_FILE, "BBR 模块开机加载"),
        (NOFILE_LIMITS_FILE, "nofile limits.d"),
        (NOFILE_SYSTEMD_FILE, "systemd DefaultLimitNOFILE"),
        (FAIL2BAN_JAIL_FILE, "fail2ban sshd 监狱"),
        (SSH_SOCKET_DROPIN, "ssh.socket 端口 drop-in"),
    ):
        ours = False
        try:
            ours = (extra.exists() and not extra.is_symlink()
                    and MANAGED_MARKER in extra.read_text(errors="ignore"))
        except OSError:
            ours = False
        entries.append({"path": str(extra), "label": label,
                        "exists": extra.exists(), "needs_root": True,
                        "kind": "managed", "ours": ours})
    entries.append({"path": str(state_dir), "label": "状态目录（原值记录、面板 token、审计日志等）",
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
    expected_bins = list(binaries) + [Path("/usr/local/bin/tuxmend")]
    for alias in _tmd_alias_candidates(binary=binary, home=home):
        exists = alias.exists() or alias.is_symlink()
        if not exists:
            continue
        ours = _tmd_alias_is_ours(alias, expected_bins + [alias.parent / "tuxmend"])
        entries.append({"path": str(alias),
                        "label": "tmd 简写命令（指向 tuxmend 的符号链接）"
                        if ours else "已存在的 tmd（不是 tuxmend 别名，拒绝删除）",
                        "exists": True,
                        "needs_root": str(alias).startswith(("/usr/", "/etc/", "/var/")),
                        "kind": "alias", "ours": ours})
    if not keep_config:
        for d in _config_dirs(home):
            entries.append({"path": str(d),
                            "label": "用户配置（fleet 机器清单等）",
                            "exists": d.exists(), "needs_root": False,
                            "kind": "config"})
    keep = ["sshd_config/resolv.conf 等 .bak-* 备份（你的数据，不动）",
            "init 装的软件包（curl/vim/htop/fail2ban 等，系统共用，不卸）",
            "防火墙规则、DNS、时区等已生效的系统改动（不回滚，怕把你锁门外）",
            "系统自动更新配置 /etc/apt/apt.conf.d/20auto-upgrades（保留）",
            "git clone 的源码目录（自己删）",
            "其他用户的 ~/.config/tuxmend（切到该用户再跑一次 uninstall）"]
    if keep_config:
        keep.append("用户配置 ~/.config/tuxmend（--keep-config）")
    return {"entries": entries, "keep": keep}


def do_uninstall(apply=False, keep_config=False, **paths):
    plan_paths = {k: v for k, v in paths.items()
                  if k in ("home", "binary", "unit_dir", "sysctl_file",
                           "state_dir", "log_file")}
    plan = uninstall_plan(keep_config=keep_config, **plan_paths)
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
            result["results"] += _remove_service_units(
                paths.get("unit_dir"), UNIT_NAMES + AUTO_UPDATE_UNITS)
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
                        re.fullmatch(r"[A-Za-z0-9_.\s-]+", str(value)):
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
    if isinstance(state.get("swapfile"), dict) and state["swapfile"].get("created_by_tuxmend"):
        if is_root:
            swap_done = _restore_tuxmend_swap(state, apply=True)
            result["results"].extend(swap_done.get("results") or [])
            if swap_done.get("error") or not swap_done["plan"]:
                result["error"] = "tuxmend swap 清理失败，已保留状态记录以便重试"
                return result
            try:
                _state_save(state, paths.get("state_dir"))
            except OSError as e:
                result["error"] = f"swap 已移除，状态保存失败：{e}"
                return result
        else:
            skipped.append("tuxmend swapfile 清理（需 sudo）")
    if is_root:
        sec = security_harden_network(
            apply=True, restore=True,
            sysctl_file=paths.get("security_sysctl_file"),
            state_file=paths.get("security_state_file"))
        if sec.get("applied") or sec.get("refused"):
            result["results"].append({
                "step": "还原内核网络安全 sysctl",
                "code": 0 if not sec.get("error") else 1,
                "output": sec.get("error") or "已还原"})
        fwd_state = Path(paths.get("forward_state_file") or FORWARD_SYSCTL_STATE)
        if fwd_state.is_file():
            try:
                originals = json.loads(fwd_state.read_text(encoding="utf-8")).get("originals") or {}
            except (OSError, ValueError):
                originals = {}
            for key, value in originals.items():
                if value is None:
                    continue
                code, out, err = run(["sysctl", "-w", f"{key}={value}"])
                result["results"].append(
                    {"step": f"还原转发 {key}={value}", "code": code,
                     "output": (out or err)[-200:]})
    elif SECURITY_SYSCTL_FILE.exists() or FORWARD_SYSCTL_FILE.exists():
        skipped.append("内核网络/转发运行时还原（需 sudo）")
    # 恢复失败就停在这里：保留状态/程序/持久化文件，修好后可幂等重试
    restore_failed = [r for r in result["results"]
                      if r["code"] != 0 and r["step"].startswith(("还原", "停用"))]
    if restore_failed or (skipped and originals):
        result["error"] = ("恢复未完成，已保留状态记录和程序以便重试："
                           + "；".join(r["step"] for r in restore_failed)
                           + ("；".join(skipped)))
        return result
    # 3) 文件/目录（binary 最后删，免得删了自己还没干完活）
    order = {"sysctl": 0, "journald": 0, "managed": 0, "state": 1, "file": 2, "config": 3,
             "alias": 4, "binary": 5}
    expected_bins = [Path(paths["binary"])] if paths.get("binary") else [Path("/usr/local/bin/tuxmend")]
    expected_bins.append(Path("/usr/local/bin/tuxmend"))
    for e in sorted((x for x in plan["entries"] if x["kind"] != "unit"),
                    key=lambda x: order.get(x["kind"], 9)):
        p = Path(e["path"])
        if not e["exists"]:
            continue
        if not (p.exists() or p.is_symlink()):
            result["results"].append({"step": f"删 {p}", "code": 0,
                                      "output": "还原时已删除"})
            continue
        if e["kind"] in ("binary", "sysctl", "journald", "managed", "alias") and not e.get("ours"):
            result["results"].append(
                {"step": f"删 {p}", "code": 1,
                 "output": "不是 tuxmend 管理的文件，拒绝删除"})
            continue
        if e["kind"] == "alias" and not _tmd_alias_is_ours(
                p, expected_bins + [p.parent / "tuxmend"]):
            result["results"].append(
                {"step": f"删 {p}", "code": 1,
                 "output": "不是指向 tuxmend 的 tmd 符号链接，拒绝删除"})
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
        except FileNotFoundError:
            result["results"].append({"step": f"删 {p}", "code": 0,
                                      "output": "还原时已删除"})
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
    def _fmt_load(v):
        try:
            return f"{float(v):.2f}"
        except (TypeError, ValueError):
            return "?"
    print(f"负载 {_fmt_load(ld['load1'])}/{_fmt_load(ld['load5'])}/{_fmt_load(ld['load15'])}  CPU {ld['cpus']} 核")
    mem = m["memory"]
    if mem:
        print(f"内存 已用 {mem['used_percent']}%  可用 {human(mem['available'])}/{human(mem['total'])}")
    for d in m["disks"]:
        print(f"磁盘 {d['mount']}  已用 {d['used_percent']}%  剩余 {human(d['free'])}")
    if not which("ss"):
        print("监听端口 查不到（缺少 ss，安装 iproute2 后重试）")
    elif not m["listening"]:
        print("监听端口 无")
    else:
        print("监听端口：")
        for p in m["listening"]:
            proc = f"  {p['process']}" if p.get("process") else ""
            print(f"  {p['port']}/{p['proto']}{proc}")
    if m.get("failed_services_note"):
        print(m["failed_services_note"])
    else:
        print(f"失败服务 {', '.join(m['failed_services']) or '无'}")
    print(f"SSH 24h 登录失败 {m['ssh_failed_logins_24h'] if m['ssh_failed_logins_24h'] is not None else '未知'}")
    if m["pending_updates"] is not None:
        print(f"待更新软件包 {m['pending_updates']} 个")


def print_audit(a):
    print(f"安全审计分 {a['score']}/100")
    mark = {"ok": "✓", "warn": "!", "info": "i"}
    for it in a["items"]:
        print(f"[{mark.get(it['status'], '?')}] {it['item']}：{it['detail']}")


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    is_net = argv[:1] == ["net"]
    parser_type = _NetParser if is_net else argparse.ArgumentParser
    parser = parser_type(prog="tuxmend", allow_abbrev=False,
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
                            ("net", "网络诊断和域名证书检查（只读）"),
                            ("disk", "磁盘体检（只读）"),
                            ("doctor", "一键体检红黄绿"),
                            ("fix", "交互式逐项修复（等同 doctor -i）"),
                            ("logins", "登录来源与 SSH 暴破检测（只读）"),
                            ("startup", "开机自启服务清单与禁用建议"),
                            ("notify", "告警推送配置与测试"),
                            ("web", "安全可控操作面板"),
                            ("ports", "端口巡检/扫描（只扫自己机器）"),
                            ("sg", "云安全组开端口引导"),
                            ("fleet", "多机巡检（SSH密钥）"),
                            ("optimize", "系统优化（只动可逆项，默认只出计划）"),
                            ("mirror", "测速换源（默认只出计划）"),
                            ("tz", "查看/设置时区与 NTP"),
                            ("hostname", "查看/修改主机名"),
                            ("service", "systemd 服务（可选：面板常驻+每日体检）"),
                            ("ssh", "SSH 状态、公钥与防锁死加固（默认只出计划）"),
                            ("security", "fail2ban / 自动安全更新 / 内核网络防护"),
                            ("forward", "IPv4/IPv6 路由转发开关（默认不开启）"),
                            ("swap", "查看或创建/移除 tuxmend Swap"),
                            ("uninstall", "完整卸载（默认只出计划）")):
        p = sub.add_parser(name, help=help_text, allow_abbrev=False)
        p.add_argument("--json", action="store_true", help="JSON 输出")
        if name in ("init", "clean", "update", "dns", "optimize", "service",
                    "uninstall", "startup", "mirror", "tz", "hostname"):
            p.add_argument("--apply", action="store_true", help="真正执行（默认 dry-run）")
        if name == "init":
            p.add_argument("--allow-port", action="append", metavar="PORT/PROTO",
                           help="显式放行业务端口，如 443/tcp 或 53/udp，可重复")
        if name == "clean":
            p.add_argument("--docker", action="store_true",
                           help="同时清理 Docker 构建缓存和悬空镜像")
        if name == "update":
            p.add_argument("--all", action="store_true",
                           help="全部系统更新（默认只装安全补丁）")
            p.add_argument("--auto", choices=("on", "off"), default=None,
                           help="开启或关闭定期自动安全补丁")
        if name in ("doctor", "check"):
            p.add_argument("--notify", action="store_true", help="发现红灯时按 notify 配置推送摘要")
        if name == "doctor":
            p.add_argument("-i", "--interactive", action="store_true",
                           help="交互式逐项修复；plain doctor / --json 仍只读")
        if name == "net":
            _net_args(p)
        if name == "dns":
            p.add_argument("--servers", help="逗号分隔，如 223.5.5.5,119.29.29.29")
        if name == "web":
            p.add_argument("--host", default="127.0.0.1")
            p.add_argument("--port", type=int, default=8765)
            p.add_argument("--token", default=None)
            p.add_argument("--allow-remote", action="store_true", help="允许非回环监听（明文 HTTP）")
            p.add_argument("--readonly", action="store_true", help="退回纯只读模式")
            p.add_argument("--show-token", action="store_true", help="显示已保存的面板 token")
        if name == "startup":
            p.add_argument("action", nargs="?", default="status",
                           choices=("status", "list", "disable", "enable"))
            p.add_argument("unit", nargs="?", default=None)
        if name == "notify":
            p.add_argument("action", nargs="?", default="show",
                           choices=("show", "set", "test"))
            p.add_argument("--webhook")
            p.add_argument("--wecom-webhook")
            p.add_argument("--telegram-token")
            p.add_argument("--telegram-chat")
            p.add_argument("--config", default=None)
        if name == "optimize":
            p.add_argument("--restore", action="store_true", help="还原 optimize 记录的原值")
            p.add_argument("--only", default=None,
                           help="只处理这些项，逗号分隔：swappiness,somaxconn,bbr,fstrim,journald,filemax,nofile,swap")
            p.add_argument("--list", action="store_true", help="列出可优化项")
            p.add_argument("--swap-size", default=None,
                           help="创建 Swap 的大小，如 512M/1G/2G/4G/8G")
        if name == "mirror":
            p.add_argument("action", nargs="?", default="test",
                           choices=("test", "set", "status"))
            p.add_argument("mirror_name", nargs="?", default=None)
        if name == "tz":
            p.add_argument("action", nargs="?", default="status",
                           choices=("status", "set", "ntp"))
            p.add_argument("value", nargs="?", default=None)
        if name == "hostname":
            p.add_argument("action", nargs="?", default="status",
                           choices=("status", "set"))
            p.add_argument("value", nargs="?", default=None)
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
        if name == "ssh":
            p.add_argument("ssh_action", nargs="?", default="status",
                           choices=("status", "keys", "add-key", "remove-key",
                                    "harden", "restore"))
            p.add_argument("ssh_target", nargs="?", default=None,
                           help="add-key 的公钥，或 remove-key 的编号/指纹")
            p.add_argument("--user", default=None, help="目标用户，默认 SUDO_USER 或 root")
            p.add_argument("--apply", action="store_true", help="真正执行（默认 dry-run）")
            p.add_argument("--force", action="store_true", help="跳过防锁死保护，需自行承担风险")
            p.add_argument("--port", type=int, default=None)
            p.add_argument("--disable-password", action="store_true")
            p.add_argument("--enable-password", action="store_true")
            p.add_argument("--root", dest="permit_root", default=None,
                           choices=("prohibit-password", "no", "yes"))
            p.add_argument("--max-tries", type=int, default=None)
            p.add_argument("--no-x11", action="store_true")
            p.add_argument("--no-empty-passwords", action="store_true")
            p.add_argument("--grace-time", type=int, default=None)
            p.add_argument("--no-firewall", action="store_true")
            p.add_argument("--backup", default=None, help="restore 时指定备份 ID")
        if name == "security":
            p.add_argument("security_action", nargs="?", default="status",
                           choices=("status", "net", "fail2ban", "auto-updates"))
            p.add_argument("--apply", action="store_true", help="真正执行（默认 dry-run）")
            p.add_argument("--restore", action="store_true", help="还原内核网络防护")
        if name == "forward":
            p.add_argument("forward_action", nargs="?", default="status",
                           choices=("status",))
            p.add_argument("--ipv4", choices=("on", "off"), default=None)
            p.add_argument("--ipv6", choices=("on", "off"), default=None)
            p.add_argument("--apply", action="store_true", help="真正执行（默认 dry-run）")
        if name == "swap":
            p.add_argument("swap_action", nargs="?", default="status",
                           choices=("status", "create", "remove"))
            p.add_argument("--size", default="2G", help="512M/1G/2G/4G/8G 或自定义如 3G")
            p.add_argument("--apply", action="store_true", help="真正执行（默认 dry-run）")
    if is_net:
        rest = [arg for arg in argv[1:] if arg != "--json"]
        if not rest or (rest[0].startswith("-") and rest[0] not in ("-h", "--help")):
            argv.insert(1, "check")
            rest.insert(0, "check")
        try:
            args = parser.parse_args(argv)
        except ValueError as exc:
            action = rest[0] if rest[0] in ("check", "domain") else None
            return _net_output(action, [], "--json" in argv, str(exc))
        return _net_cli(args)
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
        if getattr(args, "notify", False):
            doc = doctor(monitor_data=m, audit_data=a)
            sent = maybe_notify_doctor(doc, force=doc.get("level") == "red")
            if sent and sent.get("error") and not args.json:
                print("通知：" + sent["error"])
    elif args.cmd == "clean":
        r = do_clean(apply=args.apply, docker=getattr(args, "docker", False))
        if args.json:
            print(json.dumps(r, ensure_ascii=False, indent=2))
        else:
            for p in r["plan"]:
                print(f"{p['label']} {p['path']}  {human(p['size'])}")
            print(f"预计可回收约 {human(r['reclaimable_estimate'])}")
            print("将执行：" + "；".join(r["actions"]))
            print(r["note"])
            docker = r.get("docker") or {}
            if docker.get("available"):
                print(f"Docker 悬空镜像 {docker.get('dangling_count') or 0} 个；"
                      "构建缓存可用 --docker 单独确认后清理")
            elif docker.get("note"):
                print("Docker：" + docker["note"])
            if r.get("error"):
                print(r["error"])
            elif not r["applied"]:
                print("dry-run，未执行。确认后加 --apply（清理系统缓存需 sudo）")
            for res in r["results"]:
                print(f"$ {res['cmd']}  exit={res['code']}")
        if args.apply and (r.get("error") or not r.get("applied")):
            return 1
    elif args.cmd == "update":
        if getattr(args, "auto", None):
            r = do_auto_update(args.auto == "on", apply=args.apply)
            if args.json:
                print(json.dumps(r, ensure_ascii=False, indent=2))
            else:
                print((r.get("status") or {}).get("detail") or "")
                for line in r.get("plan") or []:
                    print(f"计划：{line}")
                if r.get("error"):
                    print(r["error"])
                elif r.get("hint"):
                    print(r["hint"])
            return 1 if r.get("error") or r.get("refused") else 0
        r = do_update(apply=args.apply, upgrade_all=getattr(args, "all", False))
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
    elif args.cmd in ("doctor", "fix"):
        interactive = args.cmd == "fix" or getattr(args, "interactive", False)
        if interactive and not args.json:
            if not doctor_interactive_allowed():
                print("当前不是交互终端，无法进入逐项修复，以免脚本/定时任务卡住。")
                print("请在终端运行：sudo tuxmend doctor -i    或    sudo tuxmend fix")
                print("只读体检请继续用：tuxmend doctor")
                return 2
            return run_doctor_interactive()
        r = doctor(update=update_check(), dns=dns_check(), disk=disk_report())
        if args.json:
            print(json.dumps(r, ensure_ascii=False, indent=2))
        else:
            print_doctor(r)
        if getattr(args, "notify", False):
            sent = maybe_notify_doctor(r)
            if sent and not args.json:
                print("通知：" + (sent.get("error") or f"已发送 {sent.get('sent', 0)} 条"))
    elif args.cmd == "logins":
        r = logins_report()
        if args.json:
            print(json.dumps(r, ensure_ascii=False, indent=2))
        else:
            print_logins(r)
    elif args.cmd == "startup":
        r = do_startup(args.action, args.unit, apply=args.apply)
        if args.json:
            print(json.dumps(r, ensure_ascii=False, indent=2))
        else:
            print_startup(r)
        return 1 if r.get("error") else 0
    elif args.cmd == "notify":
        try:
            if args.action == "set":
                cfg = notify_load(args.config)
                if args.webhook:
                    cfg["webhook"] = args.webhook
                if args.wecom_webhook:
                    cfg["wecom_webhook"] = args.wecom_webhook
                if args.telegram_token:
                    cfg["telegram_bot_token"] = args.telegram_token
                if args.telegram_chat:
                    cfg["telegram_chat_id"] = args.telegram_chat
                path = notify_save(cfg, args.config)
                print(f"已写入 {path}（权限 0600，密钥不会打印）")
            elif args.action == "test":
                r = notify_send("tuxmend notify test：这是一条测试消息", path=args.config)
                print(json.dumps(r, ensure_ascii=False, indent=2) if args.json else
                      (r.get("error") or f"测试推送完成，成功 {r.get('sent', 0)} 条"))
                return 1 if r.get("error") else 0
            else:
                cfg = notify_redact(notify_load(args.config))
                print(json.dumps(cfg, ensure_ascii=False, indent=2) if args.json else
                      ("通知配置：" + (json.dumps(cfg, ensure_ascii=False) if cfg else "尚未配置")))
        except ValueError as e:
            print(e)
            return 2
    elif args.cmd == "web":
        return do_web(args.host, args.port, args.token,
                      readonly=args.readonly, show_token=args.show_token,
                      allow_remote=args.allow_remote)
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
    elif args.cmd == "mirror":
        if args.action in (None, "test", "status"):
            r = mirror_test()
            if args.json:
                print(json.dumps(r, ensure_ascii=False, indent=2))
            else:
                print_mirror(r)
            return 1 if r.get("error") and not r.get("recommended") else 0
        if not args.mirror_name:
            print("mirror set 需要镜像名：official/tuna/ustc/aliyun/tencent")
            return 2
        r = do_mirror_set(args.mirror_name, apply=args.apply)
        if args.json:
            print(json.dumps(r, ensure_ascii=False, indent=2))
        else:
            print_mirror(r)
        if r.get("unchanged"):
            return 0
        return 1 if (r.get("refused") or r.get("error") or (args.apply and not r.get("applied"))) else 0
    elif args.cmd == "tz":
        if args.action == "set":
            if not args.value:
                print("tz set 需要时区名，如 Asia/Shanghai")
                return 2
            r = do_timezone(args.value, apply=args.apply)
        elif args.action == "ntp":
            enable = str(args.value or "on").lower() not in ("off", "false", "0")
            r = do_ntp(enable, apply=args.apply)
        else:
            r = {"current": settings_report()}
        if args.json:
            print(json.dumps(r, ensure_ascii=False, indent=2))
        else:
            print_settings(r)
        return 1 if r.get("error") or r.get("refused") else 0
    elif args.cmd == "hostname":
        if args.action == "set":
            if not args.value:
                print("hostname set 需要新主机名")
                return 2
            r = do_hostname(args.value, apply=args.apply)
        else:
            r = {"current": settings_report()}
        if args.json:
            print(json.dumps(r, ensure_ascii=False, indent=2))
        else:
            print_settings(r, kind="hostname")
        return 1 if r.get("error") or r.get("refused") else 0
    elif args.cmd == "optimize":
        if getattr(args, "list", False):
            r = do_optimize(apply=False)
            if args.json:
                print(json.dumps(r, ensure_ascii=False, indent=2))
            else:
                print_optimize(r)
            return 0
        r = (do_optimize_restore(apply=args.apply) if args.restore
             else do_optimize(apply=args.apply, only=getattr(args, "only", None),
                              swap_size=getattr(args, "swap_size", None)))
        if args.json:
            print(json.dumps(r, ensure_ascii=False, indent=2))
        elif args.restore:
            for line in r.get("plan") or []:
                print(f"计划：{line}")
            if r.get("error"):
                print(r["error"])
            elif r.get("hint"):
                print(r["hint"])
            for res in r.get("results") or []:
                print(f"[{res['step']}] exit={res['code']} {res['output']}")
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
        r = do_init(apply=args.apply, allow_ports=args.allow_port)
        if args.json:
            print(json.dumps(r, ensure_ascii=False, indent=2))
        else:
            for i, s in enumerate(r["steps"], 1):
                print(f"{i}. {s['name']}：{s['cmd']}")
            if r.get("error"):
                print(r["error"])
            elif not r["applied"]:
                flags = "".join(f" --allow-port {rule}" for rule in args.allow_port or ())
                print(f"dry-run，未执行。确认后：sudo tuxmend init{flags} --apply")
            for res in r.get("results", []):
                print(f"[{res['step']}] exit={res['code']} {res['output']}")
        if r.get("refused") or (args.apply and not r.get("applied")):
            return 1
    elif args.cmd == "ssh":
        action = args.ssh_action or "status"
        try:
            if action in ("status", "keys"):
                r = ssh_status(user=args.user)
                if action == "keys":
                    r = {"user": r.get("user"), "keys": r.get("keys") or [],
                         "permissions": r.get("permissions"), "error": r.get("error")}
            elif action == "add-key":
                if not args.ssh_target:
                    print("add-key 需要公钥字符串")
                    return 2
                r = ssh_key_add(args.ssh_target, user=args.user, apply=args.apply)
            elif action == "remove-key":
                if not args.ssh_target:
                    print("remove-key 需要编号或指纹")
                    return 2
                r = ssh_key_remove(args.ssh_target, user=args.user, force=args.force,
                                   apply=args.apply)
            elif action == "harden":
                pwd = None
                if args.disable_password:
                    pwd = False
                elif args.enable_password:
                    pwd = True
                r = ssh_harden(
                    port=args.port, password_auth=pwd,
                    permit_root_login=args.permit_root,
                    permit_empty_passwords=False if args.no_empty_passwords else None,
                    max_auth_tries=args.max_tries,
                    x11_forwarding=False if args.no_x11 else None,
                    login_grace_time=args.grace_time,
                    open_firewall=False if args.no_firewall else None,
                    user=args.user, force=args.force, apply=args.apply)
            else:
                r = ssh_restore(backup_id=args.backup, apply=args.apply)
        except ValueError as e:
            print(e)
            return 2
        if args.json:
            print(json.dumps(r, ensure_ascii=False, indent=2))
        elif action in ("status", "keys"):
            if action == "keys":
                for key in r.get("keys") or []:
                    print(f"#{key['index']} {key['type']} {key['fingerprint']} {key.get('comment') or ''}")
            else:
                print_ssh_status(r)
        else:
            for line in r.get("plan") or []:
                print("计划：" + str(line))
            if r.get("reminder"):
                print(r["reminder"])
            if r.get("error"):
                print(r["error"])
            elif r.get("hint"):
                print(r["hint"])
            for res in r.get("results") or []:
                print(f"[{res.get('step')}] exit={res.get('code')} {res.get('output')}")
        return 1 if r.get("error") or r.get("refused") else 0
    elif args.cmd == "security":
        action = args.security_action or "status"
        if action == "status":
            r = security_status()
            if args.json:
                print(json.dumps(r, ensure_ascii=False, indent=2))
            else:
                print_security_status(r)
            return 0
        if action == "net":
            r = security_harden_network(apply=args.apply, restore=args.restore)
        elif action == "fail2ban":
            r = security_enable_fail2ban(apply=args.apply)
        else:
            r = security_enable_auto_updates(apply=args.apply)
        if args.json:
            print(json.dumps(r, ensure_ascii=False, indent=2))
        else:
            for line in r.get("plan") or []:
                print("计划：" + str(line))
            if r.get("error"):
                print(r["error"])
            elif r.get("hint"):
                print(r["hint"])
        return 1 if r.get("error") or r.get("refused") else 0
    elif args.cmd == "forward":
        r = do_forward(ipv4=args.ipv4, ipv6=args.ipv6, apply=args.apply)
        if args.json:
            print(json.dumps(r, ensure_ascii=False, indent=2))
        else:
            st = r.get("status") or r
            print(f"IPv4 转发 {st.get('ipv4')}  IPv6 转发 {st.get('ipv6')}")
            print(st.get("note") or "")
            for line in r.get("plan") or []:
                print("计划：" + str(line))
            if r.get("error"):
                print(r["error"])
            elif r.get("hint"):
                print(r["hint"])
        return 1 if r.get("error") or r.get("refused") else 0
    elif args.cmd == "swap":
        r = do_swap(args.swap_action or "status", size=args.size, apply=args.apply)
        if args.json:
            print(json.dumps(r, ensure_ascii=False, indent=2))
        else:
            st = r.get("status") or {}
            print(f"Swap 总量 {human(st.get('total') or 0)}  已用 {human(st.get('used') or 0)}  "
                  f"tuxmend管理={st.get('ours')}")
            if st.get("blockers") and not r.get("error"):
                print("；".join(st["blockers"]))
            for line in r.get("plan") or []:
                print("计划：" + str(line))
            if r.get("error"):
                print(r["error"])
            elif r.get("hint"):
                print(r["hint"])
        return 1 if r.get("error") or r.get("refused") else 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
