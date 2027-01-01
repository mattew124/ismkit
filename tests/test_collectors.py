"""The collectors' parsers, and one real run on whatever machine the tests use."""

from __future__ import annotations

import json
import subprocess
import sys

import pytest

from ismkit.collectors import docker, linux
from ismkit.config import parse_facts
from ismkit.rules import load_builtin_pack

SSHD = """port 22
listenaddress 0.0.0.0:22
listenaddress [::]:22
permitrootlogin without-password
passwordauthentication no
kbdinteractiveauthentication yes
logingracetime 120
banner none
allowtcpforwarding yes
gatewayports no
x11forwarding yes
"""


def test_sshd():
    a = linux.parse_sshd(SSHD)
    assert a["listen_all_interfaces"] and not a["banner"] and a["login_grace_time"] == 120
    assert a["permit_root_login"] == "prohibit-password"
    assert a["password_authentication"], "keyboard-interactive is a password log-on too"
    assert a["ignore_rhosts"] is None and a["gateway_ports"] is False
    assert "password_authentication" not in linux.parse_sshd("port 22\n")


def test_firewall():
    nft = "chain input { type filter hook input priority filter; policy drop; }"
    assert linux.firewall(nft, None, "INPUT") and not linux.firewall(nft, None, "OUTPUT")
    assert linux.firewall(None, "-P INPUT DROP\n-P OUTPUT ACCEPT", "INPUT")
    assert linux.firewall(None, None, "INPUT") is None


def test_small_parsers():
    assert linux.os_support("debian", "13", "2027-01-01") == (True, 0)
    assert linux.os_support("debian", "11", "2027-01-01") == (False, 2)
    assert linux.os_support("plan9", "4", "2027-01-01") == (None, None)
    updates = "Inst a (1 Debian-Security:13)\nInst b (1 Debian:13)\nConf a (1 Debian-Security:13)"
    assert linux.security_updates(updates) == 1
    rules = ["matt ALL=(ALL) NOPASSWD: ALL\n# x ALL=(ALL) NOPASSWD: ALL", "%w ALL=NOPASSWD:/bin/a"]
    assert linux.sudo_without_password(rules) == ["matt"]
    assert linux.has_banner("Authorised users only. Activity is logged and reviewed.")
    assert not linux.has_banner("Debian GNU/Linux 13 \\n \\l") and linux.has_banner(None) is None


def test_commands(monkeypatch):
    answers = {
        "systemctl": "active\n",
        "findmnt": "/dev/mapper/root\n",
        "lsblk": "lvm\ncrypt\n",
        "modprobe": "install /bin/false\n",
        "needrestart": "NEEDRESTART-KSTA: 3\n",
        "systemd-detect-virt": "none\n",
        "sshd": SSHD,
    }
    monkeypatch.setattr(linux, "run", lambda *cmd: answers.get(cmd[0]))
    monkeypatch.setattr(linux.os.path, "exists", lambda p: False)
    assert linux.active(["x"]) and linux.encrypted_root() and linux.usb_blocked()
    assert linux.needs_reboot() is True and linux.virtualisation() == "none"
    answers.clear()
    assert linux.active(["x"]) is None and linux.encrypted_root() is None
    assert linux.usb_blocked() is None and linux.needs_reboot() is None


INFO = {
    "Name": "/web",
    "State": {"Pid": 1},
    "HostConfig": {
        "Privileged": False,
        "NetworkMode": "host",
        "ReadonlyRootfs": True,
        "SecurityOpt": ["no-new-privileges:true"],
    },
    "Mounts": [
        {"Source": "/var/run/docker.sock", "RW": False},
        {"Source": "/etc/localtime", "RW": False},
        {"Source": "/etc", "RW": True},
    ],
}


def test_container():
    a = docker.container(INFO, 0)
    assert a["runs_as_root"] and a["runtime_socket_mounted"] and a["host_root_mounted"]
    assert a["no_new_privileges"] and a["host_network"] and a["read_only_root"]
    assert docker.container({}, None)["runs_as_root"] is None


def test_docker_main(monkeypatch, capsys):
    answers = {"ps": "abc\n", "inspect": json.dumps([INFO])}
    monkeypatch.setattr(docker, "docker", lambda *a: answers[a[0]])
    docker.main()
    facts = parse_facts(json.loads(capsys.readouterr().out))
    declared = load_builtin_pack("config").subjects["container"]
    assert set(facts.assets[0].attrs) <= set(declared)


@pytest.mark.skipif(sys.platform != "linux", reason="Linux collector")
def test_linux_collector_runs_standalone():
    path = linux.__file__
    with open(path, encoding="utf-8") as fh:
        out = subprocess.run([sys.executable, "-"], stdin=fh, capture_output=True, text=True)
    assert out.returncode == 0, out.stderr
    facts = parse_facts(json.loads(out.stdout))
    subjects = load_builtin_pack("config").subjects
    for a in facts.assets:
        assert set(a.attrs) <= set(subjects[a.kind])
