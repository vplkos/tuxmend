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
