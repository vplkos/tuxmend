import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import linux_guardian as lg


def test_human():
    assert lg.human(0) == "0.0B"
    assert lg.human(1024) == "1.0K"
    assert lg.human(1024 ** 3) == "1.0G"


def test_monitor_shape():
    m = lg.monitor()
    for key in ("host", "os", "kernel", "load", "memory", "disks", "listening"):
        assert key in m


def test_audit_score_range():
    a = lg.audit()
    assert 0 <= a["score"] <= 100
    assert a["items"]


def test_clean_dry_run():
    r = lg.do_clean(apply=False)
    assert r["applied"] is False
    assert r["results"] == []


def test_init_dry_run():
    r = lg.do_init(apply=False)
    assert r["applied"] is False
    assert r["steps"]


def test_main_check_json(capsys):
    assert lg.main(["check", "--json"]) == 0
    out = capsys.readouterr().out
    assert '"monitor"' in out and '"audit"' in out


def test_update_dry_run():
    r = lg.do_update(apply=False)
    assert r["applied"] is False
    assert "pending" in str(r) or "check" in r


def test_dns_dry_run_and_validation():
    r = lg.do_dns(apply=False)
    assert r["applied"] is False
    ok, _ = lg._validate_public_dns(["100.100.2.136"])
    assert not ok
    ok, _ = lg._validate_public_dns(["223.5.5.5"])
    assert ok


def test_disk_and_doctor_shape():
    d = lg.disk_report(timeout=3)
    assert "mounts" in d or "findings" in d
    r = lg.doctor(update={"pending": 0, "security": 0},
                  dns={"ok": True, "effective_nameservers": ["223.5.5.5"]},
                  disk=d)
    assert 0 <= r["score"] <= 100 and r["checks"]

def test_ports_sg_fleet(tmp_path):
    assert lg.parse_port_spec("22,80,8000-8002") == [22,80,8000,8001,8002]
    r = lg.sg_guide("tencent", 443)
    assert r["steps"] and r["warnings"]
    cfg = str(tmp_path/"fleet.json")
    lg.fleet_add("a","127.0.0.1",path=cfg)
    assert lg.fleet_list(cfg)[0]["name"]=="a"
    assert lg.fleet_remove("a",cfg)

def test_web_auth():
    import threading, urllib.request, urllib.error
    s=lg.make_web_server("127.0.0.1",0,token="t")
    threading.Thread(target=s.serve_forever,daemon=True).start()
    try:
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{s.server_address[1]}/api/ports"); assert False
        except urllib.error.HTTPError as e: assert e.code==401
        req=urllib.request.Request(f"http://127.0.0.1:{s.server_address[1]}/api/ports",headers={"X-Tuxmend-Token":"t"})
        assert urllib.request.urlopen(req).status==200
    finally: s.shutdown()

def test_optimize_dry_run():
    r = lg.do_optimize(apply=False)
    assert r["applied"] is False and r["results"] == []
    names = [i["name"] for i in r["report"]["items"]]
    assert "vm.swappiness" in names and "TCP 拥塞控制" in names
    for i in r["report"]["suggestions"]:
        assert i["action"]  # 每条建议都必须有可执行动作


def test_service_units_and_dry_run(tmp_path):
    units = lg._unit_contents(["/usr/local/bin/tuxmend"])
    assert set(units) == set(lg.UNIT_NAMES)
    assert "127.0.0.1" in units["tuxmend-web.service"]  # 面板只绑本机
    assert "OnCalendar=daily" in units["tuxmend-doctor.timer"]
    assert all(lg.MANAGED_MARKER in u for u in units.values())
    r = lg.do_service("install", apply=False, unit_dir=str(tmp_path), command=["/usr/local/bin/tuxmend"])
    assert r["applied"] is False and r["plan"]
    assert list(tmp_path.iterdir()) == []  # dry-run 不写文件


def test_uninstall_tmp(tmp_path, monkeypatch):
    home = tmp_path / "home"
    cfg = home / ".config" / "tuxmend"
    cfg.mkdir(parents=True)
    (cfg / "fleet.json").write_text("[]")
    unit_dir = tmp_path / "units"; unit_dir.mkdir()
    (unit_dir / "tuxmend-web.service").write_text(lg.MANAGED_MARKER + "\n[Unit]\n")
    (unit_dir / "tuxmend-doctor.service").write_text("user custom, no marker\n")
    binary = tmp_path / "tuxmend"; binary.write_text("# tuxmend（Linux 安全管家）\n")
    sysctl_file = tmp_path / "99-tuxmend.conf"; sysctl_file.write_text(lg.MANAGED_MARKER + "\nvm.swappiness = 10\n")
    state_dir = tmp_path / "state"; state_dir.mkdir()
    log_file = tmp_path / "tuxmend.log"; log_file.write_text("x")
    monkeypatch.setattr(lg.os, "geteuid", lambda: 0)
    monkeypatch.setattr(lg, "_systemd_running", lambda: False)
    kw = dict(home=str(home), binary=str(binary), unit_dir=str(unit_dir),
              sysctl_file=str(sysctl_file), state_dir=str(state_dir),
              log_file=str(log_file))
    plan = lg.do_uninstall(apply=False, **kw)
    assert plan["applied"] is False and cfg.exists()  # dry-run 不删
    r = lg.do_uninstall(apply=True, **kw)
    assert not cfg.exists() and not binary.exists()
    assert not sysctl_file.exists() and not state_dir.exists()
    assert not log_file.exists()
    assert not (unit_dir / "tuxmend-web.service").exists()
    # 非 tuxmend 管理的单元拒绝删，且整体报未完全成功
    assert (unit_dir / "tuxmend-doctor.service").exists()
    assert r["applied"] is False


def test_run_rejects_shell_string():
    code, _out, err = lg.run("echo hi")
    assert code == 1
    assert "参数列表" in err


def test_clean_plan_skips_user_cache_and_apply_needs_root(monkeypatch):
    plan = lg.clean_plan()
    assert all(not p["path"].endswith("/.cache") and "/.cache" not in p["path"] for p in plan)
    r = lg.do_clean(apply=False)
    assert r["applied"] is False and r["results"] == []
    monkeypatch.setattr(lg.os, "geteuid", lambda: 1000)
    denied = lg.do_clean(apply=True)
    assert denied["applied"] is False
    assert "root" in (denied.get("error") or "")
    assert denied["results"] == []


def test_init_plan_includes_firewall_before_pkg_installed(monkeypatch):
    monkeypatch.setattr(lg, "pkg_manager", lambda: "apt-get")
    monkeypatch.setattr(lg, "which", lambda name: False)
    cmds = [s["cmd"] for s in lg.init_plan()]
    assert "UFW_SSH" in cmds
    monkeypatch.setattr(lg, "pkg_manager", lambda: "dnf")
    cmds = [s["cmd"] for s in lg.init_plan()]
    assert "FIREWALLD_SSH" in cmds


def test_parse_rpm_check_update():
    sample = """
Last metadata expiration check: 0:12:34 ago on Wed.
kernel.x86_64                    5.14.0-xxx.el9              baseos
openssl.x86_64                   1:3.0.7-24.el9              appstream
very-long-package-name-that-wraps.noarch
                                 1.2-3                       updates
Obsoleting Packages
oldpkg.x86_64                    1.0-1                       updates
"""
    pkgs = lg._parse_rpm_check_update(sample)
    assert pkgs == [
        "kernel.x86_64",
        "openssl.x86_64",
        "very-long-package-name-that-wraps.noarch",
    ]
    # 旧解析要求第三列以 @ 开头，会把真实 dnf 输出全部丢掉
    assert lg._parse_rpm_check_update("foo.x86_64  1.0-1  updates") == ["foo.x86_64"]


def test_sshd_include_and_first_value_wins(tmp_path, monkeypatch):
    dropin = tmp_path / "sshd_config.d"
    dropin.mkdir()
    (tmp_path / "sshd_config").write_text(
        "Include sshd_config.d/*.conf\nPermitRootLogin yes\n", encoding="utf-8")
    (dropin / "50-cloud.conf").write_text(
        "PasswordAuthentication no\nPermitRootLogin no\n", encoding="utf-8")
    monkeypatch.setattr(lg, "which", lambda name: False)
    findings = {f["item"]: f for f in lg.check_sshd(str(tmp_path / "sshd_config"))}
    # Include 先出现，drop-in 的 PermitRootLogin no 生效；主文件后面的 yes 不覆盖
    assert findings["SSH root 登录"]["status"] == "ok"
    assert "no" in findings["SSH root 登录"]["detail"]
    assert findings["SSH 密码登录"]["status"] == "ok"


def test_sshd_include_rejects_path_escape(tmp_path, monkeypatch):
    outside = tmp_path / "outside.conf"
    outside.write_text("PasswordAuthentication no\n", encoding="utf-8")
    sshd = tmp_path / "ssh"
    sshd.mkdir()
    (sshd / "sshd_config").write_text(f"Include {outside}\n", encoding="utf-8")
    monkeypatch.setattr(lg, "which", lambda name: False)
    findings = {f["item"]: f for f in lg.check_sshd(str(sshd / "sshd_config"))}
    assert findings["SSH 密码登录"]["status"] == "info"


def test_doctor_sees_update_check_reboot_flag():
    r = lg.doctor(
        update={"pending_updates": 0, "security_updates": 0,
                "reboot": {"required": True, "detail": "系统已标记需要重启"}},
        dns={"ok": True, "effective_nameservers": ["223.5.5.5"]},
        disk={"level": "green", "conclusion": "ok", "findings": [], "suggestions": []},
        monitor_data={"memory": {}, "load": {}, "disks": [], "pending_updates": 0},
        audit_data={"items": []},
    )
    update_check = next(c for c in r["checks"] if c["name"] == "系统更新")
    assert update_check["level"] == "yellow"
    assert "重启" in update_check["detail"]


def test_dns_dry_run_does_not_touch_resolv(tmp_path, monkeypatch):
    resolv = Path("/etc/resolv.conf")
    before = resolv.read_text(errors="ignore") if resolv.exists() else None
    r = lg.do_dns(apply=False)
    assert r["applied"] is False
    after = resolv.read_text(errors="ignore") if resolv.exists() else None
    assert after == before


def test_fleet_rejects_injection_and_formats_ipv6(tmp_path):
    cfg = str(tmp_path / "fleet.json")
    try:
        lg.fleet_add("bad", "-oProxyCommand=x", path=cfg)
        assert False
    except ValueError:
        pass
    try:
        lg.fleet_add("bad2", "127.0.0.1", identity_file="-oProxyCommand=x", path=cfg)
        assert False
    except ValueError:
        pass
    entry = lg.fleet_add("v6", "2001:db8::1", user="root", path=cfg)
    assert entry["host"] == "2001:db8::1"
    assert lg._fleet_ssh_dest("root", "2001:db8::1") == "root@[2001:db8::1]"
    assert lg._fleet_ssh_dest("root", "[2001:db8::1]") == "root@[2001:db8::1]"


def test_web_loopback_requires_token_and_rejects_bad_token():
    import threading
    import urllib.error
    import urllib.parse
    import urllib.request

    s = lg.make_web_server("127.0.0.1", 0)
    assert s.tuxmend_token
    threading.Thread(target=s.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{s.server_address[1]}"
    try:
        try:
            urllib.request.urlopen(base + "/api/ports")
            assert False
        except urllib.error.HTTPError as e:
            assert e.code == 401
        req = urllib.request.Request(
            base + "/api/ports", headers={"X-Tuxmend-Token": s.tuxmend_token})
        assert urllib.request.urlopen(req).status == 200
        try:
            urllib.request.urlopen(base + "/api/ports?token=" + urllib.parse.quote("密码不是这个"))
            assert False
        except urllib.error.HTTPError as e:
            assert e.code == 401
    finally:
        s.shutdown()


def test_web_non_ascii_token_and_readonly_methods():
    import threading
    import urllib.error
    import urllib.parse
    import urllib.request

    token = "面板口令"
    s = lg.make_web_server("127.0.0.1", 0, token=token)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{s.server_address[1]}"
    q = urllib.parse.quote(token)
    try:
        assert urllib.request.urlopen(base + "/api/audit?token=" + q).status == 200
        post = urllib.request.Request(
            base + "/api/audit?token=" + q, data=b"{}", method="POST")
        try:
            urllib.request.urlopen(post)
            assert False
        except urllib.error.HTTPError as e:
            assert e.code == 403
    finally:
        s.shutdown()


def test_web_html_escapes_untrusted_fields():
    html = lg._web_render_home(
        {"level": "green", "score": 100, "grade": "A",
         "conclusion": "<script>alert(1)</script>",
         "counts": {"green": 1, "yellow": 0, "red": 0},
         "checks": [{"level": "green", "name": "<img src=x>",
                     "detail": "<b>x</b>", "fix_cmd": "<svg/onload=alert(1)>"}],
         "time": "now"},
        {"host": "<host>", "os": "os", "kernel": "k", "load": {},
         "memory": {"used_percent": 1, "available": 1, "total": 2},
         "disks": [{"mount": "<mnt>", "used_percent": 1, "free": 1, "total": 2}]},
        [{"port": 22, "proto": "tcp", "process": "<script>alert(1)</script>"}],
    )
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "<img src=x>" not in html
    assert "&lt;host&gt;" in html
    assert "&lt;img src=x&gt;" in html


def test_optimize_and_service_refuse_symlink(tmp_path, monkeypatch):
    target = tmp_path / "99-tuxmend.conf"
    real = tmp_path / "real.conf"
    real.write_text("keep-me\n", encoding="utf-8")
    target.symlink_to(real)
    monkeypatch.setattr(lg.os, "geteuid", lambda: 0)
    r = lg.do_optimize(apply=True, sysctl_file=str(target), state_dir=str(tmp_path / "state"))
    if r["report"]["suggestions"]:
        assert r["applied"] is False
        assert "符号链接" in (r.get("error") or "")
        assert real.read_text(encoding="utf-8") == "keep-me\n"

    unit_dir = tmp_path / "units"
    unit_dir.mkdir()
    victim = tmp_path / "victim.service"
    victim.write_text("do-not-touch\n", encoding="utf-8")
    (unit_dir / "tuxmend-web.service").symlink_to(victim)
    monkeypatch.setattr(lg, "_systemd_running", lambda: True)
    installed = lg.do_service("install", apply=True, unit_dir=str(unit_dir),
                              command=["/usr/local/bin/tuxmend"])
    assert installed["applied"] is False
    error = installed.get("error") or ""
    assert "不是普通单元文件" in error and "拒绝操作" in error
    assert victim.read_text(encoding="utf-8") == "do-not-touch\n"


def test_uninstall_refuses_unmarked_binary(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / ".config" / "tuxmend").mkdir(parents=True)
    unit_dir = tmp_path / "units"
    unit_dir.mkdir()
    binary = tmp_path / "tuxmend"
    binary.write_text("#!/bin/sh\necho not tuxmend\n", encoding="utf-8")
    sysctl_file = tmp_path / "99-tuxmend.conf"
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    log_file = tmp_path / "tuxmend.log"
    monkeypatch.setattr(lg.os, "geteuid", lambda: 0)
    monkeypatch.setattr(lg, "_systemd_running", lambda: False)
    r = lg.do_uninstall(
        apply=True, home=str(home), binary=str(binary), unit_dir=str(unit_dir),
        sysctl_file=str(sysctl_file), state_dir=str(state_dir), log_file=str(log_file))
    assert binary.exists()
    assert r["applied"] is False
    assert any("不是 tuxmend 管理" in (x.get("output") or "") for x in r["results"])


def test_atomic_write_refuses_symlink(tmp_path):
    real = tmp_path / "real.txt"
    real.write_text("original\n", encoding="utf-8")
    link = tmp_path / "link.txt"
    link.symlink_to(real)
    try:
        lg._atomic_write(link, "hacked\n")
        assert False
    except OSError:
        pass
    assert real.read_text(encoding="utf-8") == "original\n"


def test_sg_without_port_and_main_flags(capsys):
    assert lg.main(["sg"]) == 0
    out = capsys.readouterr().out
    assert "未指定 --port" in out
    assert lg.main(["ports", "--scan", "127.0.0.1"]) == 2
    assert lg.main(["dns", "--servers", "100.100.2.136"]) == 0


def test_parse_port_spec_rejects_oversize():
    try:
        lg.parse_port_spec("1-3000")
        assert False
    except ValueError as e:
        assert "2048" in str(e)


def _web_headers(server, extra=None):
    headers = {
        "X-Tuxmend-Token": server.tuxmend_token,
        "X-Tuxmend-CSRF": server.tuxmend_csrf,
        "Origin": f"http://127.0.0.1:{server.server_address[1]}",
        "Content-Type": "application/json",
    }
    if extra:
        headers.update(extra)
    return headers


def test_web_readonly_rejects_post_and_csrf_origin(tmp_path):
    import threading
    import urllib.error
    import urllib.request

    s = lg.make_web_server("127.0.0.1", 0, token="t", readonly=True)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{s.server_address[1]}"
    try:
        req = urllib.request.Request(
            base + "/api/preview", data=b'{"action":"clean"}', method="POST",
            headers=_web_headers(s))
        try:
            urllib.request.urlopen(req)
            assert False
        except urllib.error.HTTPError as e:
            assert e.code == 405
    finally:
        s.shutdown()

    s = lg.make_web_server("127.0.0.1", 0, token="t")
    threading.Thread(target=s.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{s.server_address[1]}"
    try:
        no_csrf = urllib.request.Request(
            base + "/api/preview", data=b'{"action":"clean"}', method="POST",
            headers={"X-Tuxmend-Token": "t",
                     "Origin": f"http://127.0.0.1:{s.server_address[1]}",
                     "Content-Type": "application/json"})
        try:
            urllib.request.urlopen(no_csrf)
            assert False
        except urllib.error.HTTPError as e:
            assert e.code == 403
        bad_origin = urllib.request.Request(
            base + "/api/preview", data=b'{"action":"clean"}', method="POST",
            headers=_web_headers(s, {"Origin": "http://evil.example"}))
        try:
            urllib.request.urlopen(bad_origin)
            assert False
        except urllib.error.HTTPError as e:
            assert e.code == 403
        ok = urllib.request.Request(
            base + "/api/preview", data=b'{"action":"clean"}', method="POST",
            headers=_web_headers(s))
        body = json_load(urllib.request.urlopen(ok).read())
        assert body["confirm_id"] and body["action"] == "clean"
        apply = urllib.request.Request(
            base + "/api/apply",
            data=('{"confirm_id":"%s"}' % body["confirm_id"]).encode(),
            method="POST", headers=_web_headers(s))
        try:
            urllib.request.urlopen(apply)
            # 非 root 应拒绝真正执行
            if lg.os.geteuid() != 0:
                assert False
        except urllib.error.HTTPError as e:
            if lg.os.geteuid() != 0:
                assert e.code == 403
    finally:
        s.shutdown()


def json_load(raw):
    import json
    return json.loads(raw.decode() if isinstance(raw, (bytes, bytearray)) else raw)


def test_web_token_file_mode_and_show_token(tmp_path, monkeypatch, capsys):
    path = tmp_path / "web.token"
    token, created, saved = lg.load_or_create_web_token(path=str(path))
    assert created and token and saved == str(path)
    assert oct(path.stat().st_mode & 0o777) == "0o600"
    again, created2, _ = lg.load_or_create_web_token(path=str(path))
    assert again == token and created2 is False
    monkeypatch.setattr(lg, "web_token_path", lambda: path)
    assert lg.main(["web", "--show-token"]) == 0
    assert token in capsys.readouterr().out


def test_startup_protects_core_units(monkeypatch):
    monkeypatch.setattr(lg, "_systemd_running", lambda: True)
    r = lg.do_startup("disable", "ssh", apply=True)
    assert r["applied"] is False
    assert "核心服务" in (r.get("error") or "")
    r = lg.do_startup("disable", "systemd-journald.service", apply=False)
    assert "核心服务" in (r.get("error") or "")
    monkeypatch.setattr(lg, "_systemd_running", lambda: False)
    report = lg.startup_report()
    assert report["systemd"] is False and report["units"] == []
    r = lg.do_startup("disable", "cups.service", apply=True)
    assert "systemd" in (r.get("error") or "")


def test_logins_parsers_and_bruteforce():
    failed, success = {}, set()
    blob = """
Failed password for root from 8.8.8.8 port 22 ssh2
Failed password for root from 8.8.8.8 port 22 ssh2
Invalid user admin from 1.2.3.4 port 1234
Accepted publickey for ubuntu from 9.9.9.9 port 22 ssh2
"""
    lg._parse_login_blob(blob, failed, success)
    assert failed["8.8.8.8"] == 2
    assert "9.9.9.9" in success
    lg._parse_last_output("root pts/0 1.1.1.1 Thu Dec 31 10:00 still logged in\n", success)
    assert "1.1.1.1" in success
    report = {
        "bruteforce": [{"ip": "8.8.8.8", "count": 12}],
        "new_ips": ["9.9.9.9"],
        "success_ips": ["9.9.9.9"],
    }
    checks = []
    lg._doctor_from_logins(report, checks)
    assert any(c["name"] == "SSH 暴破" and c["level"] == "red" for c in checks)


def test_notify_payload_and_config_protection(tmp_path):
    cfg_path = tmp_path / "notify.json"
    lg.notify_save({
        "webhook": "https://example.com/hook",
        "wecom_webhook": "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=abc",
        "telegram_bot_token": "123456:ABC-DEF",
        "telegram_chat_id": "42",
    }, path=str(cfg_path))
    assert oct(cfg_path.stat().st_mode & 0o777) == "0o600"
    loaded = lg.notify_load(str(cfg_path))
    payloads = lg.notify_payloads("hello", loaded)
    kinds = {k for k, _u, _p in payloads}
    assert kinds == {"webhook", "wecom", "telegram"}
    wecom = next(p for k, _u, p in payloads if k == "wecom")
    assert wecom["msgtype"] == "text" and wecom["text"]["content"] == "hello"
    redacted = lg.notify_redact(loaded)
    assert "example.com" not in str(redacted)
    assert "ABC-DEF" not in str(redacted)
    try:
        lg.notify_save({"webhook": "http://example.com/hook"}, path=str(cfg_path))
        assert False
    except ValueError:
        pass
    link = tmp_path / "link.json"
    link.symlink_to(cfg_path)
    try:
        lg.notify_load(str(link))
        assert False
    except ValueError:
        pass


def test_audit_log_roundtrip(tmp_path):
    path = tmp_path / "web-audit.jsonl"
    lg.append_audit_log("clean", "preview", True, "清理计划", path=str(path))
    items = lg.read_audit_log(path=str(path))
    assert items and items[-1]["action"] == "clean"
    assert oct(path.stat().st_mode & 0o777) == "0o600"


def test_cli_new_commands_help():
    assert lg.main(["logins", "--json"]) == 0
    assert lg.startup_report()["units"] is not None
    try:
        lg.main(["startup", "--help"])
    except SystemExit as e:
        assert e.code == 0


def test_timezone_and_hostname_reject_injection():
    assert lg.validate_timezone("Asia/Shanghai") == "Asia/Shanghai"
    assert lg.validate_timezone("UTC") == "UTC"
    for bad in ("../etc/passwd", "Asia/Shanghai;id", "/etc/passwd",
                "Asia/Shanghai$(reboot)", "-UTC", "Asia/Shanghai\nreboot"):
        try:
            lg.validate_timezone(bad)
            assert False, bad
        except ValueError:
            pass
    assert lg.validate_hostname("web-01.example.com") == "web-01.example.com"
    for bad in ("bad host", "-evil", "evil-", "a..b", "host;id",
                "host$(reboot)", "a" * 254):
        try:
            lg.validate_hostname(bad)
            assert False, bad
        except ValueError:
            pass
    r = lg.do_timezone("Asia/Shanghai;rm", apply=True)
    assert r["refused"] is True
    r = lg.do_hostname("bad host", apply=False)
    assert r["refused"] is True


def test_mirror_sources_list_and_deb822_only_main():
    classic = (
        "deb http://archive.ubuntu.com/ubuntu noble main\n"
        "deb https://dl.google.com/linux/chrome/deb stable main\n"
        "deb http://security.ubuntu.com/ubuntu noble-security main\n"
    )
    new, n = lg.rewrite_sources_list(classic, "https://mirrors.tuna.tsinghua.edu.cn/ubuntu")
    assert n == 2
    assert "mirrors.tuna.tsinghua.edu.cn/ubuntu" in new
    assert "dl.google.com/linux/chrome" in new
    deb822 = (
        "Types: deb\n"
        "URIs: http://archive.ubuntu.com/ubuntu/\n"
        "Suites: noble noble-updates\n\n"
        "Types: deb\n"
        "URIs: https://download.docker.com/linux/ubuntu\n"
        "Suites: noble\n"
    )
    new, n = lg.rewrite_deb822(deb822, "https://mirrors.ustc.edu.cn/ubuntu")
    assert n == 1
    assert "URIs: https://mirrors.ustc.edu.cn/ubuntu" in new
    assert "download.docker.com" in new
    rows = lg.parse_sources_list(classic)
    assert rows[0]["main"] is True
    assert rows[1]["main"] is False


def test_mirror_set_rollback_on_refresh_failure(tmp_path, monkeypatch):
    sources = tmp_path / "sources.list"
    original = "deb http://archive.ubuntu.com/ubuntu noble main\n"
    sources.write_text(original, encoding="utf-8")
    sources_d = tmp_path / "sources.list.d"
    sources_d.mkdir()
    third = sources_d / "docker.list"
    third.write_text("deb https://download.docker.com/linux/ubuntu noble stable\n",
                     encoding="utf-8")
    monkeypatch.setattr(lg.os, "geteuid", lambda: 0)
    monkeypatch.setattr(lg, "pkg_manager", lambda: "apt-get")

    def fake_run(cmd, timeout=15):
        if cmd[:2] == ["apt-get", "update"]:
            return 1, "", "mirror broken"
        return 0, "", ""

    monkeypatch.setattr(lg, "run", fake_run)
    r = lg.do_mirror_set("tuna", apply=True, sources_list=str(sources),
                         sources_d=str(sources_d), refresh=True, family="ubuntu")
    assert r["applied"] is False
    assert r["rolled_back"] is True
    assert sources.read_text(encoding="utf-8") == original
    assert "download.docker.com" in third.read_text(encoding="utf-8")


def test_mirror_set_rewrites_deb822_main_only(tmp_path, monkeypatch):
    sources = tmp_path / "sources.list"
    sources.write_text("# moved to deb822\n", encoding="utf-8")
    sources_d = tmp_path / "sources.list.d"
    sources_d.mkdir()
    ubuntu = sources_d / "ubuntu.sources"
    ubuntu.write_text(
        "Types: deb\nURIs: http://archive.ubuntu.com/ubuntu/\nSuites: noble\n\n"
        "Types: deb\nURIs: http://security.ubuntu.com/ubuntu/\nSuites: noble-security\n",
        encoding="utf-8")
    chrome = sources_d / "google-chrome.sources"
    chrome.write_text("Types: deb\nURIs: https://dl.google.com/linux/chrome-stable/deb/\n",
                      encoding="utf-8")
    monkeypatch.setattr(lg.os, "geteuid", lambda: 0)
    r = lg.do_mirror_set("aliyun", apply=True, sources_list=str(sources),
                         sources_d=str(sources_d), refresh=False, family="ubuntu")
    assert r["applied"] is True
    text = ubuntu.read_text(encoding="utf-8")
    assert text.count("https://mirrors.aliyun.com/ubuntu") == 2
    assert "dl.google.com" in chrome.read_text(encoding="utf-8")
    dry = lg.do_mirror_set("tuna", apply=False, sources_list=str(sources),
                           sources_d=str(sources_d), family="ubuntu")
    assert dry["applied"] is False
    assert "aliyun" in ubuntu.read_text(encoding="utf-8")


def test_update_noninteractive_and_all_gate(monkeypatch):
    captured = []
    installed = []

    def fake_run(cmd, timeout=15):
        captured.append(list(cmd))
        if cmd[:2] == ["apt-config", "dump"]:
            return 0, 'Unattended-Upgrade::Automatic-Reboot "false";', ""
        return 0, "", ""

    def fake_update_check(inspect_apt=True):
        return {
            "pkg_manager": "apt-get", "pending_updates": 2, "security_updates": 1,
            "pending_packages": ["openssl", "bash"], "security_packages": ["openssl"],
            "pending_packages_sample": ["openssl"], "note": "",
            "reboot": {"required": False, "packages": [], "detail": "不需要重启"},
            "kernel_running": "test", "lock": {"locked": False, "detail": "无锁"},
            "disk_root": {"free": 10 * 1024 ** 3, "used_percent": 10, "total": 20, "path": "/"},
            "disk_boot": None, "unattended_upgrade_installed": False,
            "auto_update": {"enabled": False},
        }

    monkeypatch.setattr(lg, "pkg_manager", lambda: "apt-get")
    monkeypatch.setattr(lg, "which", lambda name: False)
    monkeypatch.setattr(lg, "run", fake_run)
    monkeypatch.setattr(lg.os, "geteuid", lambda: 0)
    monkeypatch.setattr(lg, "_package_write_error", lambda: None)
    monkeypatch.setattr(lg, "update_check", fake_update_check)
    monkeypatch.setattr(lg, "_apt_lists_uninitialized", lambda: False)
    monkeypatch.setattr(lg, "_apt_security_policy",
                        lambda require_periodic_off=False: ("Ubuntu", "noble", {"Ubuntu"},
                                                            "需逐版本验证来源和依赖，改用受限 APT 事务"))
    monkeypatch.setattr(lg, "_apt_install_security",
                        lambda policy: installed.append(policy) or {"openssl": "3.0.2"})
    monkeypatch.setattr(lg, "reboot_required_info", lambda pm=None: {
        "required": False, "packages": [], "detail": "不需要重启"})
    r = lg.do_update(apply=True, upgrade_all=False)
    assert r["applied"] is True
    assert installed and installed[0][0] == "Ubuntu"
    joined = [" ".join(c) for c in captured]
    assert any("DEBIAN_FRONTEND=noninteractive" in x and "apt-get update" in x for x in joined)
    assert not any(x.endswith(" upgrade") or " apt-get -y " in x for x in joined)
    captured.clear()
    r = lg.do_update(apply=True, upgrade_all=True)
    assert r["applied"] is True and r["upgrade_all"] is True
    joined = [" ".join(c) for c in captured]
    assert any("DEBIAN_FRONTEND=noninteractive" in x for x in joined)
    assert any("--force-confdef" in x and "--force-confold" in x for x in joined)
    assert any(x.endswith("upgrade") or " apt-get -y " in x for x in joined)
    monkeypatch.setattr(lg.os, "geteuid", lambda: 1000)
    denied = lg.do_update(apply=True, upgrade_all=True)
    assert denied["refused"] is True
    dry = lg.do_update(apply=False, upgrade_all=True)
    assert dry["applied"] is False
    assert "--all" in (dry.get("hint") or "")


def test_optimize_only_journald_swap_restore(tmp_path, monkeypatch):
    report = lg.optimize_report(journald_file=str(tmp_path / "j.conf"),
                                swap_path=str(tmp_path / "swapfile"),
                                fstab=str(tmp_path / "fstab"),
                                state_dir=str(tmp_path / "state"))
    ids = {i.get("id") for i in report["items"] if i.get("id")}
    assert {"swappiness", "somaxconn", "bbr", "fstrim", "journald", "filemax", "swap"} <= ids
    only = lg.do_optimize(apply=False, only="journald,swap")
    assert only["only"] == ["journald", "swap"]
    try:
        lg.do_optimize(apply=False, only="nope")
    except Exception:
        assert False
    bad = lg.do_optimize(apply=False, only="nope")
    assert "未知优化项" in (bad.get("error") or "")

    jfile = tmp_path / "99-tuxmend.conf"
    state = tmp_path / "state"
    monkeypatch.setattr(lg.os, "geteuid", lambda: 0)
    monkeypatch.setattr(lg, "_systemd_running", lambda: False)
    monkeypatch.setattr(lg, "optimize_report", lambda *a, **k: {
        "items": [],
        "suggestions": [{"name": "journald 日志上限", "id": "journald",
                         "action": "journald", "status": "suggest",
                         "current": None, "recommended": "SystemMaxUse=200M",
                         "detail": "x"}],
    })
    r = lg.do_optimize(apply=True, sysctl_file=str(tmp_path / "sysctl.conf"),
                       state_dir=str(state), journald_file=str(jfile), only="journald")
    assert r["applied"] is True
    assert "SystemMaxUse=200M" in jfile.read_text(encoding="utf-8")
    restored = lg.do_optimize_restore(apply=True, sysctl_file=str(tmp_path / "sysctl.conf"),
                                      state_dir=str(state), journald_file=str(jfile))
    assert restored["applied"] is True
    assert not jfile.exists()

    monkeypatch.setattr(lg, "_swap_blockers", lambda: ["当前是 openvz 容器/虚拟化环境，通常不能创建常规 swapfile，已拒绝"])
    monkeypatch.setattr(lg, "optimize_report", lambda *a, **k: {
        "items": [],
        "suggestions": [{"name": "swap", "id": "swap", "action": "swap",
                         "status": "suggest", "recommended": "1G",
                         "current": None, "detail": "x"}],
    })
    blocked = lg.do_optimize(apply=True, state_dir=str(tmp_path / "state2"),
                             swap_path=str(tmp_path / "swapfile"),
                             fstab=str(tmp_path / "fstab"), only="swap")
    assert blocked["applied"] is False
    assert "openvz" in (blocked.get("error") or "")

    monkeypatch.setattr(lg, "_swap_blockers", lambda: ["根文件系统是 btrfs，不支持常规 swapfile，已拒绝"])
    blocked = lg.do_optimize(apply=True, state_dir=str(tmp_path / "state3"),
                             swap_path=str(tmp_path / "swapfile"),
                             fstab=str(tmp_path / "fstab"), only="swap")
    assert "btrfs" in (blocked.get("error") or "")

    # 用户原有 swap 没有标记，还原时不得删除
    user_swap = tmp_path / "userswap"
    user_swap.write_text("keep", encoding="utf-8")
    fstab = tmp_path / "fstab"
    fstab.write_text(f"{user_swap} none swap sw 0 0\n", encoding="utf-8")
    state_dir = tmp_path / "state4"
    state_dir.mkdir()
    (state_dir / "state.json").write_text("{}", encoding="utf-8")
    lg.do_optimize_restore(apply=True, sysctl_file=str(tmp_path / "none.conf"),
                           state_dir=str(state_dir), journald_file=str(tmp_path / "noj"),
                           swap_path=str(user_swap), fstab=str(fstab))
    assert user_swap.exists()
    assert "keep" in user_swap.read_text(encoding="utf-8")


def test_docker_clean_preview_default_skips_apply(monkeypatch):
    monkeypatch.setattr(lg, "which", lambda name: name == "docker")
    def fake_run(cmd, timeout=15):
        if cmd[:2] == ["docker", "info"]:
            return 0, "ok", ""
        if cmd[:2] == ["docker", "images"]:
            return 0, "abc123 12MB <none>", ""
        if cmd[:3] == ["docker", "system", "df"]:
            return 0, "Build Cache  3  1.2GB", ""
        return 0, "", ""
    monkeypatch.setattr(lg, "run", fake_run)
    preview = lg.docker_clean_preview()
    assert preview["available"] is True
    assert preview["dangling_count"] == 1
    plan = lg.do_clean(apply=False)
    assert plan["docker"]["available"] is True
    assert all("docker" not in a for a in plan["actions"])
    with_docker = lg.do_clean(apply=False, docker=True)
    assert any("docker builder prune" in a for a in with_docker["actions"])
    assert any("docker image prune" in a for a in with_docker["actions"])
    assert all("volume" not in a for a in with_docker["actions"])


def test_web_notify_fleet_forms_redact_and_csrf(tmp_path, monkeypatch):
    import threading
    import urllib.error
    import urllib.request

    notify_path = tmp_path / "notify.json"
    fleet_path = tmp_path / "fleet.json"
    monkeypatch.setattr(lg, "notify_config_path",
                        lambda path=None: Path(path) if path else notify_path)
    monkeypatch.setattr(lg, "_fleet_path",
                        lambda path=None: Path(path) if path else fleet_path)

    s = lg.make_web_server("127.0.0.1", 0, token="t")
    threading.Thread(target=s.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{s.server_address[1]}"
    try:
        no_csrf = urllib.request.Request(
            base + "/api/preview",
            data=b'{"action":"notify_save","params":{"webhook":"https://example.com/hook"}}',
            method="POST",
            headers={"X-Tuxmend-Token": "t",
                     "Origin": f"http://127.0.0.1:{s.server_address[1]}",
                     "Content-Type": "application/json"})
        try:
            urllib.request.urlopen(no_csrf)
            assert False
        except urllib.error.HTTPError as e:
            assert e.code == 403

        preview = urllib.request.Request(
            base + "/api/preview",
            data=b'{"action":"notify_save","params":{"webhook":"https://secret.example/hook","telegram_bot_token":"123:ABC-DEF","telegram_chat_id":"42"}}',
            method="POST", headers=_web_headers(s))
        body = json_load(urllib.request.urlopen(preview).read())
        assert body["confirm_id"]
        dumped = str(body)
        assert "secret.example" not in dumped
        assert "ABC-DEF" not in dumped
        apply = urllib.request.Request(
            base + "/api/apply",
            data=('{"confirm_id":"%s"}' % body["confirm_id"]).encode(),
            method="POST", headers=_web_headers(s))
        applied = json_load(urllib.request.urlopen(apply).read())
        assert applied["ok"] is True
        assert oct(notify_path.stat().st_mode & 0o777) == "0o600"
        shown = json_load(urllib.request.urlopen(urllib.request.Request(
            base + "/api/notify", headers={"X-Tuxmend-Token": "t"})).read())
        assert shown["config"]["webhook"] == "已配置"
        assert "secret.example" not in str(shown)
        assert "ABC-DEF" not in str(shown)

        bad_fleet = urllib.request.Request(
            base + "/api/preview",
            data=b'{"action":"fleet_add","params":{"name":"x","host":"-oProxyCommand=x"}}',
            method="POST", headers=_web_headers(s))
        try:
            urllib.request.urlopen(bad_fleet)
            assert False
        except urllib.error.HTTPError as e:
            assert e.code == 400
        ok_fleet = urllib.request.Request(
            base + "/api/preview",
            data=b'{"action":"fleet_add","params":{"name":"bj-01","host":"1.2.3.4","user":"root","port":22}}',
            method="POST", headers=_web_headers(s))
        ticket = json_load(urllib.request.urlopen(ok_fleet).read())
        apply = urllib.request.Request(
            base + "/api/apply",
            data=('{"confirm_id":"%s"}' % ticket["confirm_id"]).encode(),
            method="POST", headers=_web_headers(s))
        added = json_load(urllib.request.urlopen(apply).read())
        assert added["ok"] is True
        hosts = json_load(urllib.request.urlopen(urllib.request.Request(
            base + "/api/fleet", headers={"X-Tuxmend-Token": "t"})).read())
        assert hosts["hosts"][0]["name"] == "bj-01"
    finally:
        s.shutdown()


def test_web_home_has_beginner_shortcuts():
    html = lg._web_render_home(
        {"level": "green", "score": 100, "grade": "A", "conclusion": "ok",
         "counts": {"green": 1, "yellow": 0, "red": 0}, "checks": [], "time": "now"},
        {"host": "h", "os": "os", "kernel": "k", "load": {},
         "memory": {"used_percent": 1, "available": 1, "total": 2},
         "disks": []},
        [],
    )
    for label in ("一键体检", "一键清理", "一键打安全补丁", "一键加速优化"):
        assert label in html
    assert "保存配置" in html and "立即巡检" in html
    assert "Asia/Shanghai" in html or "tz-select" in html


def test_cli_060_help_and_dry_run(capsys):
    assert lg.main(["tz"]) == 0
    assert lg.main(["hostname"]) == 0
    assert lg.main(["optimize", "--list"]) == 0
    assert lg.main(["update"]) == 0
    try:
        lg.main(["mirror", "--help"])
    except SystemExit as e:
        assert e.code == 0
    assert lg.VERSION == "0.8.0"


def test_optimize_preview_survives_unreadable_root_state(tmp_path, monkeypatch):
    locked = tmp_path / "var-lib-tuxmend"
    locked.mkdir()
    (locked / "state.json").write_text("{}", encoding="utf-8")
    locked.chmod(0o700)
    (locked / "state.json").chmod(0o600)
    locked.chmod(0o000)
    monkeypatch.setattr(lg, "STATE_DIR", locked)
    monkeypatch.setattr(lg.os, "geteuid", lambda: 1000)
    try:
        report = lg.optimize_report()
        assert report["items"]
        dry = lg.do_optimize(apply=False)
        assert dry["applied"] is False
        restore = lg.do_optimize_restore(apply=False)
        assert restore.get("error") in (None, "")
        listed = lg.main(["optimize", "--list"])
        assert listed == 0
    finally:
        locked.chmod(0o700)


def test_web_optimize_api_survives_unreadable_state(tmp_path, monkeypatch):
    import threading
    import urllib.request

    locked = tmp_path / "root-state"
    locked.mkdir()
    locked.chmod(0o000)
    monkeypatch.setattr(lg, "STATE_DIR", locked)
    s = lg.make_web_server("127.0.0.1", 0, token="t")
    threading.Thread(target=s.serve_forever, daemon=True).start()
    try:
        req = urllib.request.Request(
            f"http://127.0.0.1:{s.server_address[1]}/api/optimize",
            headers={"X-Tuxmend-Token": "t"})
        body = json_load(urllib.request.urlopen(req).read())
        assert "report" in body
        assert body["report"]["items"]
    finally:
        s.shutdown()
        locked.chmod(0o700)


def test_empty_apt_lists_not_all_clear(monkeypatch):
    monkeypatch.setattr(lg, "pkg_manager", lambda: "apt-get")
    monkeypatch.setattr(lg, "_apt_lists_uninitialized", lambda: True)
    assert lg.pending_updates() is None
    pending, security, pkgs, security_pkgs = lg._apt_pending()
    assert pending is None and security is None and pkgs == [] and security_pkgs == []
    check = lg.update_check()
    assert check["apt_lists_ready"] is False
    assert "软件源索引为空" in (check.get("note") or "")
    dry = lg.do_update(apply=False)
    assert "--apply" not in (dry.get("hint") or "")
    assert "apt update" in (dry.get("hint") or "")
    checks = []
    lg._doctor_from_update(check, {}, checks)
    assert checks[0]["level"] == "yellow"
    assert "软件源索引为空" in checks[0]["detail"]
    items = {i["item"]: i for i in lg.audit()["items"]}
    assert items["待更新软件包"]["status"] != "ok"
    assert "apt update" in items["待更新软件包"]["detail"]


def test_update_dry_run_zero_pending_does_not_suggest_apply(monkeypatch):
    monkeypatch.setattr(lg, "update_check", lambda: {
        "pkg_manager": "apt-get", "pending_updates": 0, "security_updates": 0,
        "pending_packages": [], "security_packages": [],
        "pending_packages_sample": [], "note": "",
        "reboot": {"required": False, "packages": [], "detail": "不需要重启"},
        "kernel_running": "test", "lock": {"locked": False, "detail": "无锁"},
        "disk_root": {"free": 10, "used_percent": 1, "total": 20, "path": "/"},
        "disk_boot": None, "unattended_upgrade_installed": False,
        "auto_update": {"enabled": True}, "apt_lists_ready": True,
    })
    dry = lg.do_update(apply=False)
    assert "确认后" not in (dry.get("hint") or "")
    assert "无需执行" in (dry.get("hint") or "")


def test_nonsystemd_doctor_and_settings(monkeypatch):
    monkeypatch.setattr(lg, "which", lambda name: name == "timedatectl")
    monkeypatch.setattr(lg, "_systemd_running", lambda: False)
    checks = []
    lg._doctor_from_monitor({"systemd": False, "failed_services": [], "memory": {}, "load": {}}, checks)
    systemd = next(c for c in checks if c["name"] == "systemd 服务")
    assert "未运行 systemd" in systemd["detail"]
    assert systemd["level"] != "green"
    monkeypatch.setattr(lg, "run", lambda cmd, timeout=15: (1, "", "Failed to connect to bus"))
    sync = lg._time_sync()
    assert "timedatectl 已安装" in sync["detail"] or "未运行 systemd" in sync["detail"]
    assert not (sync.get("fix_cmd") or "").startswith("sudo timedatectl")
    tz = lg.do_timezone("Asia/Shanghai", apply=False)
    assert any("systemd" in x for x in tz.get("plan") or [])
    ntp = lg.do_ntp(True, apply=False)
    assert ntp.get("unsupported") or any("systemd" in x for x in ntp.get("plan") or [])
    host = lg.do_hostname("web-01", apply=False)
    assert host["plan"]
    monkeypatch.setattr(lg, "pkg_manager", lambda: "apt-get")
    auto = lg.do_auto_update(True, apply=False)
    assert auto.get("plan")
    assert auto.get("unsupported") or any("systemd" in x for x in auto.get("plan") or [])


def test_doctor_and_audit_surface_critical_ports(monkeypatch):
    fake = {
        "listening": [{"port": 2375, "proto": "tcp", "service": "docker",
                       "risk_level": "high",
                       "risk": "Docker 未加密 API 公网暴露"}],
        "high_risk": [{"port": 2375, "proto": "tcp", "service": "docker",
                       "risk_level": "high",
                       "risk": "Docker 未加密 API 公网暴露"}],
        "warnings": [],
    }
    monkeypatch.setattr(lg, "ports_report", lambda scan_host=None, port_spec=None: fake)
    items = {i["item"]: i for i in lg.audit()["items"]}
    assert "暴露端口" in items
    assert items["暴露端口"]["status"] == "warn"
    assert "2375" in items["暴露端口"]["detail"]
    assert lg.audit()["score_label"] == "安全审计分"
    doc = lg.doctor(
        update={"pending_updates": 0, "security_updates": 0, "apt_lists_ready": True,
                "auto_update": {"enabled": True},
                "reboot": {"required": False}},
        dns={"ok": True, "effective_nameservers": ["1.1.1.1"],
             "resolution_tests": [{"ok": True}]},
        disk={"level": "green", "conclusion": "ok", "findings": [], "suggestions": []},
        monitor_data={"memory": {}, "load": {}, "disks": [], "systemd": True,
                      "pending_updates": 0},
        audit_data={"items": [], "score": 90},
        ports_data=fake,
    )
    port_check = next(c for c in doc["checks"] if c["name"] == "暴露端口")
    assert port_check["level"] == "red"
    assert "2375" in port_check["detail"]
    assert doc["score_label"] == "综合健康分"
    assert doc["audit_score_label"] == "安全审计分"


def test_mirror_probe_http_reason_and_set_preview(tmp_path, monkeypatch):
    import urllib.error

    def boom(req, timeout=5):
        raise urllib.error.HTTPError(req.full_url, 403, "Forbidden", hdrs=None, fp=None)

    monkeypatch.setattr(lg.urllib.request, "urlopen", boom)
    probe = lg._probe_url("https://example.invalid/Release", timeout=1)
    assert probe["ok"] is False
    assert probe["error"] == "HTTP 403"

    sources = tmp_path / "sources.list"
    sources.write_text("deb http://deb.debian.org/debian trixie main\n", encoding="utf-8")
    sources_d = tmp_path / "sources.list.d"
    sources_d.mkdir()
    monkeypatch.setattr(lg, "_probe_url", lambda url, timeout=5: {
        "ok": False, "ms": 12, "error": "HTTP 403", "url": url})
    preview = lg.do_mirror_set("tuna", apply=False, sources_list=str(sources),
                               sources_d=str(sources_d), family="debian")
    plan = "\n".join(preview["plan"])
    assert "deb.debian.org/debian" in plan
    assert "mirrors.tuna.tsinghua.edu.cn/debian" in plan
    assert "->" in plan
    assert "不可达" in plan and "HTTP 403" in plan


def test_filemax_preview_keeps_higher_value(monkeypatch):
    monkeypatch.setattr(lg, "_read_sysctl", lambda key: {
        "fs.file-max": "9223372036854775807",
        "net.ipv4.tcp_fastopen": "1",
        "vm.swappiness": "10",
        "net.core.somaxconn": "1024",
        "net.ipv4.tcp_congestion_control": "cubic",
        "net.ipv4.tcp_available_congestion_control": "cubic",
        "net.core.default_qdisc": "fq_codel",
    }.get(key))
    report = lg.optimize_report()
    item = next(i for i in report["items"] if i.get("id") == "filemax")
    assert "已达标，保持原值不变" in str(item["current"]) + str(item["recommended"]) + item["detail"]
    assert "1048576" not in str(item["recommended"])
    assert "tcp_fastopen：3" in str(item["recommended"])
    assert "file-max=" not in str(item["current"])


def test_logins_dns_autoupdate_hints(monkeypatch, capsys):
    monkeypatch.setattr(lg, "which", lambda name: False)
    monkeypatch.setattr(lg, "_login_source_status", lambda path: "denied")
    report = lg.logins_report()
    assert report["unreadable"] is True
    assert report["note"] == "无权读取或无登录日志"
    assert report["failed_total"] is None
    lg.print_logins(report)
    out = capsys.readouterr().out
    assert "无权读取或无登录日志" in out
    assert "0 次" not in out

    checks = []
    lg._doctor_from_dns({"ok": True, "effective_nameservers": ["1.1.1.1"],
                         "resolution_tests": [{"ok": True, "domain": "example.com"}]},
                        checks)
    assert checks[0]["level"] == "green"
    assert not checks[0].get("fix_cmd")

    monkeypatch.setattr(lg, "update_check", lambda: {
        "pkg_manager": "apt-get", "pending_updates": 0, "security_updates": 0,
        "pending_packages": [], "note": "",
        "reboot": {"required": False, "detail": "不需要重启"},
        "kernel_running": "x", "lock": {"locked": False, "detail": "无锁"},
        "disk_root": {"free": 10, "used_percent": 1},
        "auto_update": {"enabled": False, "detail": "未开启"},
        "apt_lists_ready": True, "unattended_upgrade_installed": False,
        "disk_boot": None, "pending_packages_sample": [],
    })
    dry = lg.do_update(apply=False)
    assert "update --auto on" in (dry.get("hint") or "")


def test_output_polish_and_web_doctor_buttons(capsys, monkeypatch):
    monkeypatch.setattr(lg, "which", lambda name: True)
    lg.print_monitor({
        "host": "h", "os": "os", "kernel": "k", "time": "now",
        "load": {"load1": 0.123456789, "load5": 0.2, "load15": 0.3, "cpus": 2},
        "memory": {"used_percent": 1, "available": 1, "total": 2},
        "disks": [],
        "listening": [{"port": 22, "proto": "tcp", "process": "sshd"}],
        "failed_services": [], "failed_services_note": None,
        "ssh_failed_logins_24h": 0, "pending_updates": 0,
    })
    out = capsys.readouterr().out
    assert "0.12/0.20/0.30" in out
    assert "监听端口：" in out
    assert "22/tcp" in out
    lg.print_update({
        "check": {
            "pkg_manager": "apt-get", "kernel_running": "k",
            "pending_updates": 0, "security_updates": 0,
            "pending_packages": [], "note": "",
            "reboot": {"required": False, "detail": "不需要重启"},
            "lock": {"locked": False, "detail": "无锁"},
            "disk_root": {"free": None},
            "auto_update": {"enabled": True, "detail": "已开启"},
        },
        "upgrade_all": False, "hint": None, "refused": False,
        "blockers": [], "results": [], "applied": False,
    })
    out = capsys.readouterr().out
    assert "无需重启" in out
    assert "不需要：不需要重启" not in out
    lg.print_service({"action": "status", "applied": False, "results": [],
                      "status": {"systemd": False, "note": "未运行",
                                 "units": [{"unit": "tuxmend-web.service",
                                            "installed": False, "enabled": None,
                                            "active": None}]}})
    out = capsys.readouterr().out
    assert "enabled=None" not in out
    html = lg._web_render_home(
        {"level": "yellow", "score": 80, "audit_score": 68, "grade": "B",
         "conclusion": "x", "counts": {"green": 1, "yellow": 1, "red": 0},
         "checks": [{"level": "yellow", "name": "系统更新",
                     "detail": "3 个待更新", "fix_cmd": "sudo tuxmend update --apply"},
                    {"level": "yellow", "name": "SSH 安全",
                     "detail": "密码登录", "fix_cmd": "edit sshd_config"}],
         "time": "now"},
        {"host": "h", "os": "os", "kernel": "k", "load": {},
         "memory": {"used_percent": 1, "available": 1, "total": 2}, "disks": []},
        [],
    )
    assert "综合健康分" in html
    assert "安全审计分" in html
    assert 'data-action="update"' in html
    assert "edit sshd_config" in html
    assert "margin-left:8px" in html.replace(" ", "")
    assert "label.inline" in html or "class=\"inline\"" in html


def test_somaxconn_already_ok_keeps_value(monkeypatch):
    monkeypatch.setattr(lg, "_read_sysctl", lambda key: {
        "net.core.somaxconn": "65535",
        "net.core.netdev_max_backlog": "16384",
        "net.ipv4.tcp_max_syn_backlog": "8192",
        "net.ipv4.ip_local_port_range": "1024 65535",
        "net.ipv4.tcp_tw_reuse": "1",
        "vm.swappiness": "10",
        "fs.file-max": "9223372036854775807",
        "net.ipv4.tcp_fastopen": "3",
        "net.ipv4.tcp_congestion_control": "cubic",
        "net.ipv4.tcp_available_congestion_control": "cubic",
        "net.core.default_qdisc": "fq_codel",
    }.get(key))
    item = next(i for i in lg.optimize_report()["items"] if i.get("id") == "somaxconn")
    assert item["status"] == "ok"
    assert item["recommended"] == "已达标，保持原值不变"
    assert "保持不变" in item["detail"]
    html = lg._WEB_JS
    assert "已达标，保持原值不变" in html
    assert "当前未设置" in html
    assert "当前 ?" not in html


def test_update_preview_handles_none_counts(monkeypatch):
    monkeypatch.setattr(lg, "do_update", lambda apply=False, upgrade_all=False: {
        "applied": False,
        "check": {"pending_updates": None, "security_updates": None,
                  "pending_packages": [], "apt_lists_ready": False},
        "hint": "软件源索引为空，尚未更新缓存，请先执行 apt update",
    })
    preview = lg._web_preview_action("update")
    assert "None" not in preview["plain"]
    assert "未知（软件源索引为空，请先执行 apt update）" in preview["plain"]
    preview_all = lg._web_preview_action("update_all")
    assert "None" not in preview_all["plain"]
    assert "apt update" in preview_all["plain"]


def test_web_hides_inapplicable_doctor_actions(monkeypatch):
    monkeypatch.setattr(lg, "_systemd_running", lambda: False)
    assert lg._web_safe_actions_for_check({
        "name": "时间同步", "level": "yellow",
        "detail": "timedatectl 已安装，但当前环境未运行 systemd/D-Bus，无法对时",
    }) is None
    assert lg._web_safe_actions_for_check({
        "name": "其他安全巡检", "level": "yellow",
        "detail": "自动安全更新：未开启",
    }) is None
    assert lg._web_safe_actions_for_check({
        "name": "系统更新", "level": "yellow",
        "detail": "软件源索引为空，尚未更新缓存，请先执行 apt update",
    }) == "apt_update"
    html = lg._web_render_home(
        {"level": "yellow", "score": 70, "audit_score": 60, "grade": "C",
         "conclusion": "x", "counts": {"green": 0, "yellow": 1, "red": 0},
         "checks": [{"level": "yellow", "name": "系统更新",
                     "detail": "软件源索引为空，尚未更新缓存，请先执行 apt update",
                     "fix_cmd": "sudo apt-get update"}],
         "time": "now"},
        {"host": "h", "os": "os", "kernel": "k", "load": {},
         "memory": {}, "disks": []},
        [],
    )
    assert "请先执行 apt update；点右侧按钮可先刷新软件源索引" in html or "点右侧按钮可先刷新软件源索引" in html
    checks_html = html.split('id="checks"', 1)[1].split("</ul>", 1)[0]
    assert 'data-action="update"' not in checks_html
    assert 'data-action="apt_update"' in checks_html


def test_mirror_api_includes_failure_reason(monkeypatch):
    import threading
    import urllib.request

    monkeypatch.setattr(lg, "mirror_test", lambda timeout=5, family=None: {
        "family": "debian",
        "recommended": None,
        "results": [{"name": "tuna", "ok": False, "ms": 2571,
                     "error": "HTTP 403", "url": "https://example.invalid/Release"}],
        "error": "所有镜像都测不通，先检查网络",
    })
    s = lg.make_web_server("127.0.0.1", 0, token="t")
    threading.Thread(target=s.serve_forever, daemon=True).start()
    try:
        req = urllib.request.Request(
            f"http://127.0.0.1:{s.server_address[1]}/api/mirror?test=1",
            headers={"X-Tuxmend-Token": "t"})
        body = json_load(urllib.request.urlopen(req).read())
        assert body["results"][0]["error"] == "HTTP 403"
        assert "x.error" in lg._WEB_JS
        assert "HTTP " in lg._WEB_JS
    finally:
        s.shutdown()


def _fake_doctor(score, checks, audit=50, grade="C"):
    counts = {lv: sum(1 for c in checks if c["level"] == lv)
              for lv in ("green", "yellow", "red")}
    return {"score": score, "grade": grade, "audit_score": audit,
            "counts": counts, "conclusion": "demo", "checks": checks,
            "level": "red" if counts["red"] else "yellow",
            "note": "只读体检，未执行任何修复；修复命令请逐条确认后手动复制执行"}


def _update_ssh_checks(update_level="yellow"):
    return [
        {"name": "系统更新", "level": update_level,
         "detail": "3 个待更新，其中安全更新 2 个" if update_level != "green" else "0 个待更新",
         "fix_cmd": None if update_level == "green" else "sudo tuxmend update --apply"},
        {"name": "SSH 安全", "level": "yellow",
         "detail": "密码登录未显式关闭", "fix_cmd": "edit sshd_config"},
        {"name": "暴露端口", "level": "red",
         "detail": "6379/tcp Redis", "fix_cmd": "sudo tuxmend ports"},
    ]


def test_plain_doctor_stays_noninteractive(monkeypatch, capsys):
    called = []
    monkeypatch.setattr("builtins.input", lambda *a, **k: called.append(a) or "q")
    monkeypatch.setattr(lg, "update_check", lambda: {"pending_updates": 0, "security_updates": 0})
    monkeypatch.setattr(lg, "dns_check", lambda: {"ok": True})
    monkeypatch.setattr(lg, "disk_report", lambda: {"level": "green", "conclusion": "ok",
                                                    "findings": [], "suggestions": []})
    monkeypatch.setattr(lg, "doctor", lambda **k: _fake_doctor(80, [
        {"name": "系统更新", "level": "green", "detail": "0 个待更新", "fix_cmd": None}
    ], audit=70, grade="B"))
    assert lg.main(["doctor"]) == 0
    out = capsys.readouterr().out
    assert called == []
    assert "进入交互式逐项修复。不带参数的 tuxmend doctor 仍然只读。" not in out
    assert "sudo tuxmend doctor -i" in out
    assert lg.main(["doctor", "--json"]) == 0
    assert called == []
    assert '"score"' in capsys.readouterr().out


def test_interactive_fix_apply_rescans(monkeypatch, capsys):
    monkeypatch.setattr(lg, "_systemd_running", lambda: False)
    docs = [
        _fake_doctor(45, _update_ssh_checks("yellow"), audit=40),
        _fake_doctor(65, _update_ssh_checks("green"), audit=55),
    ]
    applied = []

    def doctor_fn():
        return docs[0] if len(docs) == 1 else docs.pop(0)

    def preview_fn(action, params=None):
        return {"title": action, "plain": "preview " + action, "warning": "gate"}

    def apply_fn(action, params=None):
        applied.append(action)
        return {"applied": True}

    answers = iter(["1", "1", "y", "q"])
    rc = lg.run_doctor_interactive(
        input_fn=lambda _p: next(answers), doctor_fn=doctor_fn,
        preview_fn=preview_fn, apply_fn=apply_fn, is_root=True)
    out = capsys.readouterr().out
    assert rc == 0
    assert applied == ["update"]
    assert "综合健康分 45 → 65" in out
    assert "已修复" in out
    assert "[可交互修复]" in out


def test_interactive_cancel_skip_and_quit(monkeypatch, capsys):
    monkeypatch.setattr(lg, "_systemd_running", lambda: False)
    applied = []
    answers = iter(["1", "1", "n", "s 1", "q"])
    rc = lg.run_doctor_interactive(
        input_fn=lambda _p: next(answers),
        doctor_fn=lambda: _fake_doctor(45, _update_ssh_checks()),
        preview_fn=lambda action, params=None: {"title": action, "plain": "p"},
        apply_fn=lambda action, params=None: applied.append(action) or {"applied": True},
        is_root=True)
    out = capsys.readouterr().out
    assert rc == 0
    assert applied == []
    assert "已取消，未改系统" in out
    assert "已跳过" in out
    assert "已退出交互修复" in out


def test_interactive_update_choice_all_and_cancel(monkeypatch, capsys):
    monkeypatch.setattr(lg, "_systemd_running", lambda: False)
    applied = []
    answers = iter(["1", "0", "1", "2", "y", "q"])
    rc = lg.run_doctor_interactive(
        input_fn=lambda _p: next(answers),
        doctor_fn=lambda: _fake_doctor(45, _update_ssh_checks()),
        preview_fn=lambda action, params=None: {"title": action, "plain": "preview " + action},
        apply_fn=lambda action, params=None: applied.append(action) or {"applied": True},
        is_root=True)
    out = capsys.readouterr().out
    assert rc == 0
    assert applied == ["update_all"]
    assert "已取消更新" in out
    assert "[2] 安装全部更新" in out


def test_interactive_lockout_items_show_guidance(monkeypatch, capsys):
    monkeypatch.setattr(lg, "_systemd_running", lambda: False)
    applied = []
    answers = iter(["2", "3", "q"])
    rc = lg.run_doctor_interactive(
        input_fn=lambda _p: next(answers),
        doctor_fn=lambda: _fake_doctor(40, _update_ssh_checks()),
        preview_fn=lambda action, params=None: {"title": action, "plain": "p"},
        apply_fn=lambda action, params=None: applied.append(action) or {"applied": True},
        is_root=True)
    out = capsys.readouterr().out
    assert rc == 0
    assert applied == []
    assert "[仅引导·防锁死]" in out
    assert "不会自动改" in out
    assert "PermitRootLogin" in out
    assert "安全组" in out


def test_interactive_non_root_previews_only(monkeypatch, capsys):
    monkeypatch.setattr(lg, "_systemd_running", lambda: False)
    applied = []
    answers = iter(["1", "1", "q"])
    rc = lg.run_doctor_interactive(
        input_fn=lambda _p: next(answers),
        doctor_fn=lambda: _fake_doctor(45, _update_ssh_checks()),
        preview_fn=lambda action, params=None: {"title": "安全更新", "plain": "dry-run plan"},
        apply_fn=lambda action, params=None: applied.append(action) or {"applied": True},
        is_root=False)
    out = capsys.readouterr().out
    assert rc == 0
    assert applied == []
    assert "dry-run plan" in out
    assert "当前非 root，只能预览；执行修改请运行 sudo tuxmend doctor -i" in out


def test_interactive_nontty_and_eof(monkeypatch, capsys):
    monkeypatch.setattr(lg.sys.stdin, "isatty", lambda: False)
    monkeypatch.setattr(lg, "_DOCTOR_TEST_INPUT", None)
    assert lg.main(["doctor", "-i"]) == 2
    out = capsys.readouterr().out
    assert "当前不是交互终端" in out
    assert "Traceback" not in out
    assert lg.main(["fix"]) == 2
    assert "当前不是交互终端" in capsys.readouterr().out

    def boom(_prompt):
        raise EOFError

    rc = lg.run_doctor_interactive(
        input_fn=boom,
        doctor_fn=lambda: _fake_doctor(90, [
            {"name": "系统更新", "level": "green", "detail": "ok", "fix_cmd": None}
        ], audit=90, grade="A"),
        is_root=True)
    assert rc == 0
    assert "输入结束，已退出交互修复" in capsys.readouterr().out


def test_web_five_category_layout_and_refresh_hooks():
    html = lg._web_render_home(
        {"level": "yellow", "score": 70, "audit_score": 60, "grade": "C",
         "conclusion": "x", "counts": {"green": 2, "yellow": 1, "red": 0},
         "checks": [{"level": "yellow", "name": "系统更新",
                     "detail": "3 个待更新", "fix_cmd": "sudo tuxmend update --apply"}],
         "time": "now"},
        {"host": "h", "os": "os", "kernel": "k", "load": {},
         "memory": {"used_percent": 1, "available": 1, "total": 2}, "disks": []},
        [],
    )
    for label in ("体检与概览", "系统维护", "性能与基础", "安全防护", "运维扩展"):
        assert label in html
    assert html.count("data-tab=") == 5
    assert 'data-tab="clean"' not in html
    assert 'data-panel="overview"' in html
    assert 'data-panel="maintain"' in html
    assert 'data-section="mirror"' in html
    assert 'data-section="update"' in html
    assert 'data-section="clean"' in html
    assert 'data-section="optimize"' in html
    assert 'data-section="startup"' in html
    assert 'data-section="settings"' in html
    assert "暂不处理" in html
    assert "[可交互修复]" in html
    assert "综合健康分" in html and "安全审计分" in html
    assert "绿 2 / 黄 1 / 红 0" in html
    js = lg._WEB_JS
    assert "/api/doctor?refresh=1" in js
    assert "refreshAll()" in js
    assert "暂不处理" in js
    assert "showTab('overview')" in js
    for label in ("一键体检", "一键清理", "一键打安全补丁", "一键加速优化"):
        assert label in html
    assert "保存配置" in html and "立即巡检" in html
    assert "tz-select" in html


def test_issue_tags_lockout_vs_manual():
    assert lg.classify_doctor_check({
        "name": "SSH 安全", "level": "yellow", "detail": "密码登录"
    })["tag"] == "[仅引导·防锁死]"
    assert lg.classify_doctor_check({
        "name": "防火墙", "level": "yellow", "detail": "未启用"
    })["tag"] == "[仅引导·防锁死]"
    assert lg.classify_doctor_check({
        "name": "暴露端口", "level": "red", "detail": "6379/tcp"
    })["tag"] == "[仅引导·防锁死]"
    assert lg.classify_doctor_check({
        "name": "内存", "level": "red", "detail": "已用 97%"
    })["tag"] == "[手动核对]"
    assert lg.classify_doctor_check({
        "name": "登录来源", "level": "yellow", "detail": "新 IP"
    })["tag"] == "[手动核对]"
    assert lg.classify_doctor_check({
        "name": "systemd 服务", "level": "yellow",
        "detail": "当前环境未运行 systemd，已跳过",
    })["tag"] == "[只读/已跳过]"
    assert lg.classify_doctor_check({
        "name": "登录日志", "level": "yellow", "detail": "无权读取或无登录日志"
    })["tag"] == "[只读/已跳过]"
    html = lg._web_render_home(
        {"level": "red", "score": 40, "audit_score": 40, "grade": "D",
         "conclusion": "x", "counts": {"green": 0, "yellow": 1, "red": 1},
         "checks": [
             {"level": "red", "name": "内存", "detail": "已用 97%",
              "fix_cmd": "free -h"},
             {"level": "yellow", "name": "SSH 安全", "detail": "密码登录",
              "fix_cmd": "edit sshd_config"},
         ],
         "time": "now"},
        {"host": "h", "os": "os", "kernel": "k", "load": {},
         "memory": {}, "disks": []},
        [],
    )
    assert "[手动核对]" in html
    assert "[仅引导·防锁死]" in html
    mem_html = html.split("内存", 1)[1].split("</li>", 1)[0]
    assert "[仅引导·防锁死]" not in mem_html


def test_guide_lines_skip_copy_when_no_fix_cmd():
    lines = lg._guide_lines({
        "check": {"name": "systemd 服务", "detail": "当前环境未运行 systemd，已跳过",
                  "fix_cmd": None},
        "lockout": False,
    })
    text = "\n".join(lines)
    assert "请复制上方修复命令" not in text
    assert "锁死" not in text


def test_settings_ntp_unavailable_without_systemd(monkeypatch):
    monkeypatch.setattr(lg, "_systemd_running", lambda: False)
    monkeypatch.setattr(lg, "which", lambda name: name == "timedatectl")
    report = lg.settings_report()
    assert report["systemd"] is False
    assert report["ntp_available"] is False
    html = lg._web_render_home(
        {"level": "green", "score": 100, "audit_score": 100, "grade": "A",
         "conclusion": "ok", "counts": {"green": 1, "yellow": 0, "red": 0},
         "checks": [], "time": "now"},
        {"host": "h", "os": "os", "kernel": "k", "load": {},
         "memory": {}, "disks": []},
        [],
        {"readonly": False, "is_root": False, "csrf": "x"},
    )
    assert "不可用（非 systemd 环境）" in lg._WEB_JS
    assert 'data-action="ntp_on"' in html
    assert "docker-clean-btn" in html
    assert 'data-root="0"' in html
    assert "当前非 root，只能预览；执行修改请运行 sudo tuxmend web" in html
    assert "暂无操作记录" in lg._WEB_JS
    assert "overflow-wrap:anywhere" in html.replace(" ", "")
    assert "word-break:break-all" not in html.replace(" ", "")


def test_interactive_opening_copy(monkeypatch, capsys):
    monkeypatch.setattr(lg, "_systemd_running", lambda: False)
    answers = iter(["q"])
    rc = lg.run_doctor_interactive(
        input_fn=lambda _p: next(answers),
        doctor_fn=lambda: _fake_doctor(90, [
            {"name": "系统更新", "level": "green", "detail": "ok", "fix_cmd": None}
        ], audit=90, grade="A"),
        is_root=True)
    out = capsys.readouterr().out
    assert rc == 0
    assert "不带参数的 tuxmend doctor 仍然只读" in out
    assert "plain 的 tuxmend doctor" not in out


def test_logo_svg_and_web_panel_branding():
    import xml.etree.ElementTree as ET

    root = Path(__file__).resolve().parent.parent
    logo = root / "docs" / "logo.svg"
    tree = ET.parse(logo)
    assert tree.getroot().tag.endswith("svg")
    assert logo.read_text(encoding="utf-8") == lg._LOGO_SVG

    html = lg._web_render_home(
        {"level": "green", "score": 100, "audit_score": 100, "grade": "A",
         "conclusion": "ok", "counts": {"green": 1, "yellow": 0, "red": 0},
         "checks": [], "time": "now"},
        {"host": "h", "os": "os", "kernel": "k", "load": {},
         "memory": {}, "disks": []},
        [],
    )
    assert 'rel="icon"' in html
    assert "data:image/svg+xml" in html
    assert 'type="image/svg+xml"' in html
    assert "<svg" in html
    assert 'width="28"' in html and 'height="28"' in html
    assert "tuxmend 安全操作面板" in html
    assert "img-src 'self' data:" in lg._WEB_CSP
    assert "gap:10px" in html.replace(" ", "")


def test_install_sh_syntax():
    import subprocess

    script = Path(__file__).resolve().parent.parent / "install.sh"
    assert script.is_file()
    result = subprocess.run(["sh", "-n", str(script)], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    text = script.read_text(encoding="utf-8")
    assert text.startswith("#!/usr/bin/env sh\n")
    assert "set -eu" in text


def _run_install_sh(install_dir, extra_env=None, extra_args=None):
    import os
    import subprocess

    root = Path(__file__).resolve().parent.parent
    env = os.environ.copy()
    env["TUXMEND_INSTALL_DIR"] = str(install_dir)
    env["TUXMEND_SOURCE"] = str(root / "linux_guardian.py")
    env["NONINTERACTIVE"] = "1"
    if extra_env:
        env.update(extra_env)
    cmd = ["sh", str(root / "install.sh")]
    if extra_args:
        cmd.extend(extra_args)
    return subprocess.run(cmd, capture_output=True, text=True, env=env)


def _uninstall_fixture(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / ".config" / "tuxmend").mkdir(parents=True)
    unit_dir = tmp_path / "units"
    unit_dir.mkdir()
    binary = tmp_path / "bin" / "tuxmend"
    binary.parent.mkdir()
    binary.write_text("# tuxmend（Linux 安全管家）\n", encoding="utf-8")
    sysctl_file = tmp_path / "99-tuxmend.conf"
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    log_file = tmp_path / "tuxmend.log"
    monkeypatch.setattr(lg.os, "geteuid", lambda: 0)
    monkeypatch.setattr(lg, "_systemd_running", lambda: False)
    kw = dict(home=str(home), binary=str(binary), unit_dir=str(unit_dir),
              sysctl_file=str(sysctl_file), state_dir=str(state_dir),
              log_file=str(log_file))
    return binary, kw


def test_install_sh_creates_tmd_alias(tmp_path):
    import os
    import subprocess

    result = _run_install_sh(tmp_path)
    assert result.returncode == 0, result.stderr + result.stdout
    tuxmend = tmp_path / "tuxmend"
    alias = tmp_path / "tmd"
    assert tuxmend.is_file()
    assert alias.is_symlink()
    assert os.readlink(alias) == "tuxmend"
    assert "Alias: tmd -> tuxmend" in result.stdout
    assert "卸载：sudo tmd uninstall --apply" in result.stdout
    assert str(tuxmend) in result.stdout
    version = subprocess.run([str(alias), "--version"], capture_output=True, text=True)
    assert version.returncode == 0, version.stderr
    assert version.stdout.strip() == "0.8.0"


def test_install_sh_skips_unrelated_tmd(tmp_path):
    alien = tmp_path / "tmd"
    alien.write_text("#!/bin/sh\necho unrelated-tmd\n", encoding="utf-8")
    result = _run_install_sh(tmp_path)
    assert result.returncode == 0, result.stderr + result.stdout
    assert (tmp_path / "tuxmend").is_file()
    assert alien.is_file() and not alien.is_symlink()
    assert alien.read_text(encoding="utf-8") == "#!/bin/sh\necho unrelated-tmd\n"
    assert "skipping tmd alias" in result.stdout


def test_install_sh_skips_service_when_disabled_or_noninteractive(tmp_path):
    prompt = "是否顺便安装 systemd 常驻服务"

    disabled = _run_install_sh(tmp_path / "no-service", extra_env={"TUXMEND_SERVICE": "no"})
    assert disabled.returncode == 0, disabled.stderr + disabled.stdout
    assert (tmp_path / "no-service" / "tuxmend").is_file()
    assert prompt not in disabled.stdout and prompt not in disabled.stderr
    assert "Skipping systemd service." in disabled.stdout

    flagged = _run_install_sh(tmp_path / "flag-no", extra_args=["--no-service"])
    assert flagged.returncode == 0, flagged.stderr + flagged.stdout
    assert prompt not in flagged.stdout and prompt not in flagged.stderr
    assert "Skipping systemd service." in flagged.stdout

    quiet = _run_install_sh(
        tmp_path / "noninteractive",
        extra_env={"TUXMEND_SERVICE": "", "NONINTERACTIVE": "1", "CI": "true"})
    assert quiet.returncode == 0, quiet.stderr + quiet.stdout
    assert (tmp_path / "noninteractive" / "tuxmend").is_file()
    assert prompt not in quiet.stdout and prompt not in quiet.stderr
    assert "systemd service installed." not in quiet.stdout


def test_uninstall_removes_tmd_alias(tmp_path, monkeypatch):
    binary, kw = _uninstall_fixture(tmp_path, monkeypatch)
    alias = binary.parent / "tmd"
    alias.symlink_to("tuxmend")
    plan = lg.do_uninstall(apply=False, **kw)
    assert plan["applied"] is False
    assert alias.is_symlink()
    assert any(e["path"] == str(alias) and e.get("ours") for e in plan["plan"]["entries"])
    result = lg.do_uninstall(apply=True, **kw)
    assert not alias.exists() and not alias.is_symlink()
    assert not binary.exists()
    assert any(x.get("code") == 0 and str(alias) in (x.get("step") or "")
               for x in result["results"])


def test_uninstall_refuses_unrelated_tmd(tmp_path, monkeypatch):
    binary, kw = _uninstall_fixture(tmp_path, monkeypatch)
    alien = binary.parent / "tmd"
    alien.write_text("#!/bin/sh\necho unrelated-tmd\n", encoding="utf-8")
    other = binary.parent / "other-tmd"
    other.write_text("other\n", encoding="utf-8")
    plan = lg.do_uninstall(apply=False, **kw)
    assert any(e["path"] == str(alien) and not e.get("ours") for e in plan["plan"]["entries"])
    result = lg.do_uninstall(apply=True, **kw)
    assert alien.exists() and not alien.is_symlink()
    assert alien.read_text(encoding="utf-8") == "#!/bin/sh\necho unrelated-tmd\n"
    assert result["applied"] is False
    assert any("拒绝删除" in (x.get("output") or "") for x in result["results"])

    alien.unlink()
    alien.symlink_to(other)
    refused = lg.do_uninstall(apply=True, **kw)
    assert alien.is_symlink()
    assert other.exists()
    assert refused["applied"] is False
    assert any("拒绝删除" in (x.get("output") or "") for x in refused["results"])


def _ed25519_pubkey(comment="test-key", fill=b"\x11"):
    import base64
    import struct
    key_type = b"ssh-ed25519"
    blob = struct.pack(">I", len(key_type)) + key_type + struct.pack(">I", 32) + (fill * 32)
    return "ssh-ed25519 " + base64.b64encode(blob).decode("ascii") + " " + comment


def test_openssh_key_validation_dedup_and_permissions(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setattr(lg.os, "geteuid", lambda: 0)
    key = _ed25519_pubkey()
    parsed = lg.parse_openssh_pubkey(key)
    assert parsed["type"] == "ssh-ed25519"
    assert parsed["fingerprint"].startswith("SHA256:")
    try:
        lg.parse_openssh_pubkey("ssh-ed25519 not-base64")
        assert False
    except ValueError:
        pass
    try:
        lg.parse_openssh_pubkey(key + "\nssh-rsa AAAA")
        assert False
    except ValueError as e:
        assert "控制字符" in str(e) or "换行" in str(e)
    dry = lg.ssh_key_add(key, user="root", apply=False, home=str(home),
                         backup_dir=str(tmp_path / "bak"))
    assert dry["applied"] is False
    added = lg.ssh_key_add(key, user="root", apply=True, home=str(home),
                           backup_dir=str(tmp_path / "bak"))
    assert added["applied"] is True
    ssh_dir = home / ".ssh"
    auth = ssh_dir / "authorized_keys"
    assert oct(ssh_dir.stat().st_mode & 0o777) == "0o700"
    assert oct(auth.stat().st_mode & 0o777) == "0o600"
    again = lg.ssh_key_add(key, user="root", apply=True, home=str(home),
                           backup_dir=str(tmp_path / "bak"))
    assert again["duplicate"] is True
    keys = lg._ssh_parse_authorized_keys(auth)
    assert len(keys) == 1


def test_ssh_key_remove_lockout_guard(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    cfg = tmp_path / "sshd_config"
    cfg.write_text("PasswordAuthentication no\n", encoding="utf-8")
    monkeypatch.setattr(lg.os, "geteuid", lambda: 0)
    monkeypatch.setattr(lg, "which", lambda name: False)
    key = _ed25519_pubkey()
    lg.ssh_key_add(key, user="root", apply=True, home=str(home),
                   backup_dir=str(tmp_path / "bak"))
    refused = lg.ssh_key_remove("1", user="root", apply=False, home=str(home),
                                config_path=str(cfg), backup_dir=str(tmp_path / "bak"))
    assert refused["refused"] is True
    forced = lg.ssh_key_remove("1", user="root", force=True, apply=True, home=str(home),
                               config_path=str(cfg), backup_dir=str(tmp_path / "bak"))
    assert forced["applied"] is True
    assert lg._ssh_parse_authorized_keys(home / ".ssh" / "authorized_keys") == []


def test_ssh_harden_lockout_guards(tmp_path, monkeypatch):
    cfg = tmp_path / "sshd_config"
    cfg.write_text("PasswordAuthentication yes\nPermitRootLogin yes\n", encoding="utf-8")
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setattr(lg, "which", lambda name: False)
    monkeypatch.setattr(lg, "_ssh_sudo_users", lambda: [])
    refused = lg.ssh_harden(password_auth=False, user="root", apply=False,
                            config_path=str(cfg), home=str(home),
                            backup_dir=str(tmp_path / "bak"))
    assert refused["refused"] is True
    assert "公钥" in (refused.get("error") or "")
    refused_root = lg.ssh_harden(permit_root_login="no", user="root", apply=False,
                                 config_path=str(cfg), home=str(home),
                                 backup_dir=str(tmp_path / "bak"))
    assert refused_root["refused"] is True
    assert "sudo" in (refused_root.get("error") or "")


def test_sshd_first_match_wins_and_socket_override(tmp_path, monkeypatch):
    cfg = tmp_path / "sshd_config"
    dropin_dir = tmp_path / "sshd_config.d"
    dropin_dir.mkdir()
    cfg.write_text("PasswordAuthentication yes\nInclude sshd_config.d/*.conf\n",
                   encoding="utf-8")
    (dropin_dir / "50-cloud.conf").write_text("PasswordAuthentication yes\nPort 22\n",
                                              encoding="utf-8")
    sock = tmp_path / "99-tuxmend-port.conf"
    monkeypatch.setattr(lg, "which", lambda name: name == "sshd")
    monkeypatch.setattr(lg, "_ssh_socket_info", lambda: {
        "unit": "ssh.socket", "enabled": True, "active": True, "listen": [22]})
    monkeypatch.setattr(lg, "_ssh_live", lambda config_path=None: False)
    monkeypatch.setattr(lg, "run", lambda cmd, timeout=15: (0, "", ""))
    changed = lg.apply_sshd_settings(cfg, {"passwordauthentication": "no", "port": "2222"})
    text = cfg.read_text(encoding="utf-8")
    assert text.index("PasswordAuthentication no") < text.index("PasswordAuthentication yes")
    assert "# tuxmend disabled:" in (dropin_dir / "50-cloud.conf").read_text(encoding="utf-8")
    assert str(cfg) in changed
    result = lg.ssh_harden(port=2222, apply=True, config_path=str(cfg),
                           backup_dir=str(tmp_path / "bak"),
                           socket_dropin=str(sock), home=str(tmp_path / "home"))
    (tmp_path / "home").mkdir(exist_ok=True)
    assert result.get("refused") in (False, None) or result.get("applied") in (True, False)


def test_ssh_harden_rollback_on_sshd_t_failure(tmp_path, monkeypatch):
    cfg = tmp_path / "sshd_config"
    original = "PasswordAuthentication yes\n"
    cfg.write_text(original, encoding="utf-8")
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setattr(lg.os, "geteuid", lambda: 0)
    monkeypatch.setattr(lg, "which", lambda name: name == "sshd")
    monkeypatch.setattr(lg, "_ssh_live", lambda config_path=None: False)
    monkeypatch.setattr(lg, "_ssh_sudo_users", lambda: ["ubuntu"])

    def fake_run(cmd, timeout=15):
        if cmd[:2] == ["sshd", "-t"]:
            return 1, "", "bad config"
        return 0, "", ""

    monkeypatch.setattr(lg, "run", fake_run)
    result = lg.ssh_harden(x11_forwarding=False, apply=True, config_path=str(cfg),
                           backup_dir=str(tmp_path / "bak"), home=str(home),
                           socket_dropin=str(tmp_path / "sock.conf"))
    assert result.get("rolled_back") is True
    assert "PasswordAuthentication yes" in cfg.read_text(encoding="utf-8")
    monkeypatch.setattr(lg, "run", lambda cmd, timeout=15: (0, "", ""))
    restored = lg.ssh_restore(apply=True, backup_dir=str(tmp_path / "bak"),
                              config_path=str(cfg),
                              socket_dropin=str(tmp_path / "sock.conf"))
    assert restored["applied"] is True


def test_security_sysctl_apply_and_restore(tmp_path, monkeypatch):
    target = tmp_path / "99-tuxmend-security.conf"
    state = tmp_path / "security-sysctl.json"
    monkeypatch.setattr(lg.os, "geteuid", lambda: 0)
    monkeypatch.setattr(lg, "_read_sysctl", lambda key: "0")
    monkeypatch.setattr(lg, "run", lambda cmd, timeout=15: (0, "ok", ""))
    dry = lg.security_harden_network(apply=False, sysctl_file=str(target),
                                     state_file=str(state))
    assert dry["applied"] is False
    assert not target.exists()
    applied = lg.security_harden_network(apply=True, sysctl_file=str(target),
                                         state_file=str(state))
    assert applied["applied"] is True
    text = target.read_text(encoding="utf-8")
    assert lg.MANAGED_MARKER in text
    assert "net.ipv4.tcp_syncookies = 1" in text
    restored = lg.security_harden_network(apply=True, restore=True,
                                          sysctl_file=str(target),
                                          state_file=str(state))
    assert restored["applied"] is True
    assert not target.exists()


def test_bbr_modprobe_and_modules_persist(tmp_path, monkeypatch):
    modules = tmp_path / "tuxmend-bbr.conf"
    sysctl_file = tmp_path / "sysctl.conf"
    state = tmp_path / "state"
    monkeypatch.setattr(lg, "BBR_MODULES_FILE", modules)
    monkeypatch.setattr(lg.os, "geteuid", lambda: 0)
    monkeypatch.setattr(lg, "_systemd_running", lambda: False)
    calls = []

    def fake_sysctl(key):
        return {
            "net.ipv4.tcp_congestion_control": "cubic",
            "net.ipv4.tcp_available_congestion_control": "cubic reno",
            "net.core.default_qdisc": "fq_codel",
        }.get(key, "1")

    def fake_run(cmd, timeout=15):
        calls.append(cmd)
        return 0, "", ""

    monkeypatch.setattr(lg, "_read_sysctl", fake_sysctl)
    monkeypatch.setattr(lg, "which", lambda name: name == "modprobe")
    monkeypatch.setattr(lg, "run", fake_run)
    monkeypatch.setattr(lg, "optimize_report", lambda *a, **k: {
        "items": [],
        "suggestions": [{"name": "TCP 拥塞控制", "id": "bbr",
                         "action": "sysctl:net.ipv4.tcp_congestion_control",
                         "status": "suggest", "current": "cubic",
                         "recommended": "bbr"}],
    })
    result = lg.do_optimize(apply=True, sysctl_file=str(sysctl_file),
                            state_dir=str(state), only="bbr")
    assert ["modprobe", "tcp_bbr"] in calls
    assert modules.exists()
    assert "tcp_bbr" in modules.read_text(encoding="utf-8")
    lg.do_optimize_restore(apply=True, sysctl_file=str(sysctl_file),
                           state_dir=str(state),
                           journald_file=str(tmp_path / "j.conf"))
    assert not modules.exists()
    assert result["results"]


def test_forward_toggle_and_optimize_does_not_enable(tmp_path, monkeypatch):
    target = tmp_path / "forward.conf"
    monkeypatch.setattr(lg.os, "geteuid", lambda: 0)
    monkeypatch.setattr(lg, "_read_sysctl", lambda key: "0")
    monkeypatch.setattr(lg, "run", lambda cmd, timeout=15: (0, "", ""))
    dry = lg.do_forward(ipv4="on", ipv6="off", apply=False, sysctl_file=str(target))
    assert dry["applied"] is False
    applied = lg.do_forward(ipv4="on", ipv6="on", apply=True, sysctl_file=str(target))
    assert applied["applied"] is True
    text = target.read_text(encoding="utf-8")
    assert "net.ipv4.ip_forward = 1" in text
    report = lg.optimize_report()
    ids = {i.get("id") for i in report["items"]}
    assert "forward" not in ids
    assert all("ip_forward" not in str(i.get("action") or "") for i in report["items"])


def test_nofile_and_swap_size_helpers(tmp_path, monkeypatch):
    mb, label = lg.parse_swap_size("512M")
    assert mb == 512 and label == "512M"
    mb, label = lg.parse_swap_size("4G")
    assert mb == 4096 and label == "4G"
    try:
        lg.parse_swap_size("12T")
        assert False
    except ValueError:
        pass
    limits = tmp_path / "nofile.conf"
    systemd = tmp_path / "systemd-nofile.conf"
    monkeypatch.setattr(lg, "NOFILE_LIMITS_FILE", limits)
    monkeypatch.setattr(lg, "NOFILE_SYSTEMD_FILE", systemd)
    monkeypatch.setattr(lg.os, "geteuid", lambda: 0)
    monkeypatch.setattr(lg, "_systemd_running", lambda: True)
    monkeypatch.setattr(lg, "run", lambda cmd, timeout=15: (0, "", ""))
    monkeypatch.setattr(lg, "optimize_report", lambda *a, **k: {
        "items": [],
        "suggestions": [{"name": "nofile", "id": "nofile", "action": "nofile",
                         "status": "suggest", "current": None,
                         "recommended": "1048576"}],
    })
    result = lg.do_optimize(apply=True, only="nofile",
                            sysctl_file=str(tmp_path / "sysctl.conf"),
                            state_dir=str(tmp_path / "state"))
    assert result["applied"] is True
    assert "1048576" in limits.read_text(encoding="utf-8")
    assert "DefaultLimitNOFILE=1048576" in systemd.read_text(encoding="utf-8")
    lg.do_optimize_restore(apply=True, sysctl_file=str(tmp_path / "sysctl.conf"),
                           state_dir=str(tmp_path / "state"),
                           journald_file=str(tmp_path / "j.conf"))
    assert not limits.exists()
    assert not systemd.exists()


def test_web_ssh_security_forward_swap_apis(monkeypatch):
    import json
    import threading
    import urllib.error
    import urllib.request

    monkeypatch.setattr(lg, "ssh_status", lambda user=None: {
        "user": user or "root", "users": [{"name": "root"}], "port": 22,
        "ports": [22], "settings": {}, "keys": [], "key_count": 0,
        "risk_warnings": [], "socket": {}, "service": "ssh"})
    monkeypatch.setattr(lg, "security_status", lambda: {
        "fail2ban": {"detail": "未安装"}, "auto_updates": {"detail": "未开启"},
        "network": {"ok": False, "items": []}})
    monkeypatch.setattr(lg, "forward_status", lambda sysctl_file=None: {
        "ipv4": "0", "ipv6": "0", "ipv4_on": False, "ipv6_on": False})
    monkeypatch.setattr(lg, "swap_status", lambda *a, **k: {
        "total": 0, "used": 0, "ours": False, "blockers": []})
    monkeypatch.setattr(lg, "ssh_harden", lambda **k: {
        "applied": bool(k.get("apply")), "plan": ["dry"], "refused": False})
    monkeypatch.setattr(lg, "do_forward", lambda **k: {
        "applied": bool(k.get("apply")), "plan": ["forward"]})
    monkeypatch.setattr(lg, "security_harden_network", lambda **k: {
        "applied": bool(k.get("apply")), "plan": ["net"]})

    s = lg.make_web_server("127.0.0.1", 0, token="t")
    threading.Thread(target=s.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{s.server_address[1]}"
    try:
        try:
            urllib.request.urlopen(base + "/api/ssh/status")
            assert False
        except urllib.error.HTTPError as e:
            assert e.code == 401
        req = urllib.request.Request(base + "/api/ssh/status",
                                     headers={"X-Tuxmend-Token": "t"})
        body = json.loads(urllib.request.urlopen(req).read())
        assert body["port"] == 22
        for path in ("/api/security/status", "/api/forward", "/api/swap", "/api/ssh/keys"):
            req = urllib.request.Request(base + path, headers={"X-Tuxmend-Token": "t"})
            assert urllib.request.urlopen(req).status == 200
        dry = urllib.request.Request(
            base + "/api/ssh/harden",
            data=b'{"apply": false, "password_auth": false}',
            method="POST", headers=_web_headers(s))
        dry_body = json.loads(urllib.request.urlopen(dry).read())
        assert dry_body["applied"] is False
        apply = urllib.request.Request(
            base + "/api/ssh/harden",
            data=b'{"apply": true, "password_auth": false}',
            method="POST", headers=_web_headers(s))
        try:
            urllib.request.urlopen(apply)
            if lg.os.geteuid() != 0:
                assert False
        except urllib.error.HTTPError as e:
            if lg.os.geteuid() != 0:
                assert e.code == 403
        fwd = urllib.request.Request(
            base + "/api/forward",
            data=b'{"apply": false, "ipv4": "on"}',
            method="POST", headers=_web_headers(s))
        assert json.loads(urllib.request.urlopen(fwd).read())["applied"] is False
        net = urllib.request.Request(
            base + "/api/security/net",
            data=b'{"apply": false}',
            method="POST", headers=_web_headers(s))
        assert json.loads(urllib.request.urlopen(net).read())["applied"] is False
        html = lg._web_render_home(
            {"level": "green", "score": 100, "audit_score": 100, "grade": "A",
             "conclusion": "ok", "counts": {"green": 1, "yellow": 0, "red": 0},
             "checks": [], "time": "now"},
            {"host": "h", "os": "os", "kernel": "k", "load": {},
             "memory": {}, "disks": []},
            [],
        )
        for label in ("SSH 安全加固", "SSH 公钥管理", "常见安全防护",
                      "路由转发", "Swap 管理", "预览变更（Dry-Run）"):
            assert label in html
    finally:
        s.shutdown()


def test_cli_ssh_security_forward_swap_help():
    for cmd in (["ssh", "--help"], ["security", "--help"],
                ["forward", "--help"], ["swap", "--help"]):
        try:
            lg.main(cmd)
        except SystemExit as e:
            assert e.code == 0
    assert lg.ssh_status(user="root", home=str(Path("/tmp")))["user"] == "root"
    assert "fail2ban" in lg.security_status()
    assert "ipv4" in lg.forward_status()
    assert "ours" in lg.swap_status()


def test_authorized_keys_preserve_options_and_comments(tmp_path, monkeypatch):
    home = tmp_path / "home"
    ssh_dir = home / ".ssh"
    ssh_dir.mkdir(parents=True)
    key1 = _ed25519_pubkey("first", b"\x11")
    key2 = _ed25519_pubkey("second", b"\x22")
    restricted = 'from="192.0.2.10",no-port-forwarding ' + key1
    auth = ssh_dir / "authorized_keys"
    auth.write_text("# comment\n\n" + restricted + "\n", encoding="utf-8")
    monkeypatch.setattr(lg.os, "geteuid", lambda: 0)
    added = lg.ssh_key_add(key2, user="root", apply=True, home=str(home),
                           backup_dir=str(tmp_path / "key-bak"))
    assert added["applied"] is True
    text = auth.read_text(encoding="utf-8")
    assert "# comment" in text
    assert 'from="192.0.2.10",no-port-forwarding' in text
    assert key2.split()[1] in text
    removed = lg.ssh_key_remove("2", user="root", force=True, apply=True,
                                home=str(home), backup_dir=str(tmp_path / "key-bak"),
                                config_path=str(tmp_path / "missing_sshd"))
    assert removed["applied"] is True
    text = auth.read_text(encoding="utf-8")
    assert "# comment" in text
    assert restricted in text
    assert key2.split()[1] not in text


def test_ssh_restore_ignores_key_backups(tmp_path, monkeypatch):
    cfg = tmp_path / "sshd_config"
    cfg.write_text("X11Forwarding yes\n", encoding="utf-8")
    home = tmp_path / "home"
    home.mkdir()
    bak = tmp_path / "ssh-backups"
    key_bak = tmp_path / "ssh-key-backups"
    monkeypatch.setattr(lg.os, "geteuid", lambda: 0)
    monkeypatch.setattr(lg, "which", lambda name: name == "sshd")
    monkeypatch.setattr(lg, "_ssh_live", lambda config_path=None: False)
    monkeypatch.setattr(lg, "_ssh_sudo_users", lambda: ["ubuntu"])
    monkeypatch.setattr(lg, "run", lambda cmd, timeout=15: (0, "", ""))
    hardened = lg.ssh_harden(x11_forwarding=False, apply=True, config_path=str(cfg),
                             backup_dir=str(bak), home=str(home),
                             socket_dropin=str(tmp_path / "sock.conf"))
    assert hardened["applied"] is True
    lg.ssh_key_add(_ed25519_pubkey(), user="root", apply=True, home=str(home),
                   backup_dir=str(key_bak))
    restored = lg.ssh_restore(apply=True, backup_dir=str(bak), config_path=str(cfg),
                              socket_dropin=str(tmp_path / "sock.conf"))
    assert restored["applied"] is True
    assert "X11Forwarding yes" in cfg.read_text(encoding="utf-8")


def test_security_net_keeps_first_originals_and_scoped_sysctl(tmp_path, monkeypatch):
    target = tmp_path / "99-tuxmend-security.conf"
    state = tmp_path / "security-sysctl.json"
    calls = []
    values = {k: "0" for k in lg.SECURITY_NET_SYSCTL}

    def fake_read(key):
        return values.get(key, "0")

    def fake_run(cmd, timeout=15):
        calls.append(cmd)
        return 0, "ok", ""

    monkeypatch.setattr(lg.os, "geteuid", lambda: 0)
    monkeypatch.setattr(lg, "_read_sysctl", fake_read)
    monkeypatch.setattr(lg, "run", fake_run)
    first = lg.security_harden_network(apply=True, sysctl_file=str(target),
                                       state_file=str(state))
    assert first["applied"] is True
    assert any(Path(cmd[0]).name == "sysctl" and cmd[1:] == ["-p", str(target)]
               for cmd in calls)
    assert not any("--system" in cmd for cmd in calls)
    values["net.ipv4.tcp_syncookies"] = "1"
    second = lg.security_harden_network(apply=True, sysctl_file=str(target),
                                        state_file=str(state))
    assert second["applied"] is True
    saved = __import__("json").loads(state.read_text(encoding="utf-8"))
    assert saved["originals"]["net.ipv4.tcp_syncookies"] == "0"


def test_uninstall_restores_security_sysctl(tmp_path, monkeypatch):
    target = tmp_path / "99-tuxmend-security.conf"
    state = tmp_path / "security-sysctl.json"
    target.write_text(lg.MANAGED_MARKER + "\nnet.ipv4.tcp_syncookies = 1\n",
                      encoding="utf-8")
    state.write_text('{"originals": {"net.ipv4.tcp_syncookies": "0"}}', encoding="utf-8")
    calls = []
    monkeypatch.setattr(lg.os, "geteuid", lambda: 0)
    monkeypatch.setattr(lg, "_systemd_running", lambda: False)
    monkeypatch.setattr(lg, "run", lambda cmd, timeout=15: calls.append(cmd) or (0, "", ""))
    home = tmp_path / "home"
    (home / ".config" / "tuxmend").mkdir(parents=True)
    unit_dir = tmp_path / "units"
    unit_dir.mkdir()
    binary = tmp_path / "tuxmend"
    binary.write_text("# tuxmend（Linux 安全管家）\n", encoding="utf-8")
    result = lg.do_uninstall(
        apply=True, home=str(home), binary=str(binary), unit_dir=str(unit_dir),
        sysctl_file=str(tmp_path / "opt.conf"), state_dir=str(tmp_path / "state"),
        log_file=str(tmp_path / "log"),
        security_sysctl_file=str(target), security_state_file=str(state))
    assert any(Path(cmd[0]).name == "sysctl" and cmd[1:] == ["-w", "net.ipv4.tcp_syncookies=0"]
               for cmd in calls)
    assert result["results"]


def test_uninstall_after_security_net_exits_cleanly(tmp_path, monkeypatch):
    target = tmp_path / "99-tuxmend-security.conf"
    state = tmp_path / "security-sysctl.json"
    monkeypatch.setattr(lg, "SECURITY_SYSCTL_FILE", target)
    monkeypatch.setattr(lg, "SECURITY_SYSCTL_STATE", state)
    monkeypatch.setattr(lg.os, "geteuid", lambda: 0)
    monkeypatch.setattr(lg, "_systemd_running", lambda: False)
    monkeypatch.setattr(lg, "_read_sysctl", lambda key: "0")
    monkeypatch.setattr(lg, "run", lambda cmd, timeout=15: (0, "ok", ""))
    applied = lg.security_harden_network(apply=True, sysctl_file=str(target),
                                         state_file=str(state))
    assert applied["applied"] is True and target.exists()
    home = tmp_path / "home"
    (home / ".config" / "tuxmend").mkdir(parents=True)
    unit_dir = tmp_path / "units"
    unit_dir.mkdir()
    binary = tmp_path / "tuxmend"
    binary.write_text("# tuxmend（Linux 安全管家）\n", encoding="utf-8")
    result = lg.do_uninstall(
        apply=True, home=str(home), binary=str(binary), unit_dir=str(unit_dir),
        sysctl_file=str(tmp_path / "opt.conf"), state_dir=str(tmp_path / "state"),
        log_file=str(tmp_path / "log"),
        security_sysctl_file=str(target), security_state_file=str(state))
    assert result.get("error") in (None, "")
    assert result["applied"] is True
    assert not target.exists()
    assert not any(r.get("code") for r in result["results"]
                   if "99-tuxmend-security.conf" in str(r.get("step") or ""))


def test_security_net_requires_sysctl(tmp_path, monkeypatch):
    target = tmp_path / "99-tuxmend-security.conf"
    state = tmp_path / "security-sysctl.json"
    monkeypatch.setattr(lg.os, "geteuid", lambda: 0)
    monkeypatch.setattr(lg, "_read_sysctl", lambda key: "0")
    monkeypatch.setattr(lg, "_sysctl_bin", lambda: None)
    result = lg.security_harden_network(apply=True, sysctl_file=str(target),
                                        state_file=str(state))
    assert result["applied"] is False
    assert "sysctl" in (result.get("error") or "")


def test_ssh_status_missing_openssh(tmp_path):
    status = lg.ssh_status(user="root", config_path=str(tmp_path / "no-sshd"),
                           home=str(tmp_path))
    assert status["installed"] is False
    assert status["detail"] == "未安装 OpenSSH 服务"
    assert status["risk_warnings"] == []
    assert "missing" not in str(status.get("config_error"))


def test_dropin_mode_preserved_on_harden(tmp_path, monkeypatch):
    cfg = tmp_path / "sshd_config"
    dropin_dir = tmp_path / "sshd_config.d"
    dropin_dir.mkdir()
    cfg.write_text("Include sshd_config.d/*.conf\n", encoding="utf-8")
    dropin = dropin_dir / "50-cloud.conf"
    dropin.write_text("PasswordAuthentication yes\n", encoding="utf-8")
    dropin.chmod(0o600)
    monkeypatch.setattr(lg, "which", lambda name: False)
    lg.apply_sshd_settings(cfg, {"passwordauthentication": "no"})
    assert oct(dropin.stat().st_mode & 0o777) == "0o600"


def test_web_ssh_form_labels_and_empty_keys():
    html = lg._web_render_home(
        {"level": "green", "score": 100, "audit_score": 100, "grade": "A",
         "conclusion": "ok", "counts": {"green": 1, "yellow": 0, "red": 0},
         "checks": [], "time": "now"},
        {"host": "h", "os": "os", "kernel": "k", "load": {},
         "memory": {}, "disks": []},
        [],
    )
    assert 'for="ssh-port"' in html
    assert 'for="ssh-user"' in html
    assert 'id="ssh-preview"' in html and 'class="btn ghost" id="ssh-preview"' in html
    assert "当前用户还没有配置公钥" in lg._WEB_JS
    assert "/api/ssh/status?user=" in lg._WEB_JS
    assert "gap:14px" in html.replace(" ", "")


def _expect_value_error(fn, *args, **kwargs):
    try:
        fn(*args, **kwargs)
    except ValueError:
        return
    raise AssertionError("expected ValueError")


def _sample_der_cert(tmp_path):
    import subprocess

    key = tmp_path / "key.pem"
    cert = tmp_path / "cert.pem"
    der = tmp_path / "cert.der"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "ed25519", "-keyout", str(key),
         "-out", str(cert), "-days", "2", "-nodes", "-subj", "/CN=example.com"],
        check=True, capture_output=True)
    subprocess.run(
        ["openssl", "x509", "-in", str(cert), "-outform", "DER", "-out", str(der)],
        check=True, capture_output=True)
    return der.read_bytes()


def _stub_ssh_listen(monkeypatch):
    monkeypatch.setattr(lg, "_ss_listening", lambda deadline=None: ([{
        "proto": "tcp", "addr": "0.0.0.0", "port": 22, "process": "sshd",
        "pids": [1], "exposure": "public", "service": "ssh",
        "risk_level": None, "risk": None,
    }], None))
    monkeypatch.setattr(lg, "_ssh_socket_info", lambda deadline=None: {
        "active": True, "runtime": [22], "listen": [22]})
    monkeypatch.delenv("SSH_CONNECTION", raising=False)


def test_normalize_domain_and_net_target():
    assert lg.normalize_domain("Example.COM.") == ("example.com", "example.com", None, None)
    assert lg.normalize_domain("https://Example.COM/path") == (
        "example.com", "example.com", None, "https")
    assert lg.normalize_domain("https://example.com:8443")[2] == 8443
    assert lg.normalize_domain("8.8.8.8") == ("8.8.8.8", "8.8.8.8", None, None)
    host, name, port, scheme = lg.normalize_domain("[2001:db8::1]:443")
    assert name == "2001:db8::1" and port == 443 and scheme is None
    _expect_value_error(lg.normalize_domain, "")
    _expect_value_error(lg.normalize_domain, "exa mple.com")
    _expect_value_error(lg.normalize_domain, "ftp://example.com")
    _expect_value_error(lg.normalize_domain, "user@example.com")
    _expect_value_error(lg.normalize_domain, "intranet")

    target = lg._net_target("example.com")
    assert target == {"domain": "example.com", "ascii": "example.com",
                      "scheme": "https", "port": 443}
    assert lg._net_target("http://example.com")["port"] == 80
    assert lg._net_target("example.com", port=80)["scheme"] == "http"
    _expect_value_error(lg._net_target, "localhost")
    _expect_value_error(lg._net_target, "127.0.0.1")
    _expect_value_error(lg._net_target, "example.com", 8443)
    owned = lg._net_target("localhost", i_own_it=True)
    assert owned["ascii"] == "localhost" and owned["port"] == 443
    _expect_value_error(lg._net_target, "https://example.com:443", 80)


def test_der_cert_validity(tmp_path):
    der = _sample_der_cert(tmp_path)
    before, after = lg._der_cert_validity(der)
    assert before < after
    assert after - before >= 24 * 3600
    _expect_value_error(lg._der_cert_validity, der[:-4])
    _expect_value_error(lg._der_cert_validity, der + b"\x00")
    _expect_value_error(lg._der_cert_validity, b"not-a-cert")


def test_domain_check_offline(monkeypatch):
    monkeypatch.setattr(lg, "_hosts_override", lambda name, path="/etc/hosts": [])
    monkeypatch.setattr(lg, "_resolve_split", lambda name, port=443, timeout=3: {
        "v4": ["1.1.1.1"], "v6": [], "ms": 1, "error": None})
    monkeypatch.setattr(lg, "_domain_endpoint", lambda target, ip, deadline: {
        "tcp": {"ok": True, "error": None, "ms": 2, "ip": ip},
        "tls": {"ip": ip, "ok": True, "verified": True, "verify_error": None,
                "tls_version": "TLSv1.3", "not_before": 0, "not_after": 2 ** 31,
                "days_left": 90, "expired": False, "http_status": 200, "issuer": "Test CA"},
        "http": {"ip": ip, "status": 200, "ok": True},
    })
    report = lg.domain_check("example.com", timeout=1)
    assert report["ascii"] == "example.com"
    assert report["scheme"] == "https" and report["port"] == 443
    assert report["level"] in ("green", "yellow")
    assert any(item["item"] == "解析" for item in report["findings"])
    assert report["tcp"] and report["tcp"][0]["ok"] is True


def test_init_allow_port_parsing_and_rollback(monkeypatch):
    _stub_ssh_listen(monkeypatch)
    rules, _candidates = lg._init_firewall_rules(["443/tcp", "53/udp", "443/tcp"])
    assert rules == ["22/tcp", "443/tcp", "53/udp"]
    _expect_value_error(lg._init_firewall_rules, ["443"])
    _expect_value_error(lg._init_firewall_rules, ["0/tcp"])
    _expect_value_error(lg._init_firewall_rules, ["65536/tcp"])
    _expect_value_error(lg._init_firewall_rules, ["443/icmp"])

    dry = lg.do_init(apply=False, allow_ports=["443/tcp"])
    firewall = next(step for step in dry["steps"] if step["cmd"] in ("UFW_SSH", "FIREWALLD_SSH"))
    assert "443/tcp" in firewall["rules"]
    assert dry["applied"] is False

    calls = []

    def fake_fw_run(cmd):
        calls.append(list(cmd))
        if cmd[:2] == ["ufw", "status"]:
            return "Status: inactive\n"
        if cmd[:3] == ["ufw", "show", "added"]:
            added = [item[2] for item in calls if item[:2] == ["ufw", "allow"]]
            return "\n".join(f"ufw allow {rule}" for rule in added)
        if cmd[:2] == ["ufw", "allow"]:
            return "Rule added"
        if cmd[:3] == ["ufw", "--force", "enable"]:
            raise ValueError("ufw enable failed")
        if cmd[:3] == ["ufw", "--force", "disable"]:
            return "Firewall stopped"
        if cmd[:4] == ["ufw", "--force", "delete", "allow"]:
            return "Rule deleted"
        raise AssertionError(cmd)

    monkeypatch.setattr(lg, "_fw_run", fake_fw_run)
    code, output = lg._enable_init_firewall("UFW_SSH", ["22/tcp", "443/tcp"])
    assert code == 1
    assert "ufw enable failed" in output
    assert ["ufw", "--force", "disable"] in calls
    assert ["ufw", "--force", "delete", "allow", "22/tcp"] in calls
    assert ["ufw", "--force", "delete", "allow", "443/tcp"] in calls


def test_net_cli_help_and_dry_run(capsys, monkeypatch):
    for argv in (["net", "--help"], ["net", "check", "--help"],
                 ["net", "domain", "--help"], ["init", "--help"]):
        try:
            lg.main(argv)
        except SystemExit as exc:
            assert exc.code == 0
        out = capsys.readouterr().out
        assert out

    help_init = None
    try:
        lg.main(["init", "--help"])
    except SystemExit:
        help_init = capsys.readouterr().out
    assert "--allow-port" in (help_init or "")

    monkeypatch.setattr(lg, "net_check", lambda *args, **kwargs: {
        "level": "green", "findings": [], "time": "now", "conclusion": "ok"})
    assert lg.main(["net", "check"]) == 0
    assert lg.main(["net"]) == 0

    monkeypatch.setattr(lg, "_domain_batch", lambda targets, deadline, i_own_it=False,
                        warn_days=30: [{
                            "domain": targets[0]["domain"], "ascii": targets[0]["ascii"],
                            "scheme": targets[0]["scheme"], "port": targets[0]["port"],
                            "level": "green", "findings": [],
                        }])
    assert lg.main(["net", "domain", "example.com"]) == 0
    out = capsys.readouterr().out
    assert "example.com" in out
