"""Collect linux-host and sshd facts. Standard library only; run as root for complete results."""

import datetime as dt
import glob
import json
import os
import platform
import re
import shutil
import subprocess

# End of security support (Debian: including LTS; Ubuntu: standard support) and release order.
SUPPORT = {
    "debian": [("11", "2026-08-31"), ("12", "2028-06-30"), ("13", "2030-06-30")],
    "ubuntu": [("22.04", "2027-06-01"), ("24.04", "2029-05-31"), ("26.04", "2031-05-31")],
}
ANTIVIRUS = ("clamav-daemon", "clamav-clamonacc", "sophos-spl", "mdatp", "esets")
EDR = ("wazuh-agent", "ossec", "falcon-sensor", "mdatp", "falco", "falco-modern-bpf", "sentinelone")
SHIPPERS = ("alloy", "promtail", "filebeat", "vector", "fluent-bit", "systemd-journal-upload")


def run(*cmd):
    """Standard output, or None when the command is missing or fails."""
    path = shutil.which(cmd[0]) or shutil.which(cmd[0], path="/usr/sbin:/sbin:/usr/bin:/bin")
    if not path:
        return None
    try:
        r = subprocess.run(
            [path, *cmd[1:]],
            capture_output=True,
            text=True,
            timeout=120,
            env={**os.environ, "LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"},
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    return r.stdout if r.returncode == 0 else None


def read(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return None


def active(units):
    """True when any unit runs; None when systemd cannot be asked."""
    if run("systemctl", "--version") is None:
        return None
    return any((run("systemctl", "is-active", u) or "").strip() == "active" for u in units)


def virtualisation():
    if (run("systemd-detect-virt", "-c") or "none").strip() != "none":
        return "container"
    out = run("systemd-detect-virt", "-v")
    return "vm" if out and out.strip() != "none" else "none"


def os_support(ident, version, today):
    table = SUPPORT.get(ident, [])
    names = [v for v, _ in table]
    if version not in names:
        return None, None
    return table[names.index(version)][1] >= today, len(names) - 1 - names.index(version)


def secure_boot():
    if not os.path.isdir("/sys/firmware/efi"):
        return False
    for path in glob.glob("/sys/firmware/efi/efivars/SecureBoot-*"):
        try:
            with open(path, "rb") as fh:
                return fh.read()[-1:] == b"\x01"
        except OSError:
            return None
    return None


def firewall(nft, iptables, chain):
    """Default-deny for one chain from an nftables rule set and ``iptables -S`` output."""
    if nft is None and iptables is None:
        return None
    hook = chain.lower()
    if re.search(rf"type filter hook {hook} [^}}]*?policy drop", nft or ""):
        return True
    return f"-P {chain} DROP" in (iptables or "")


def security_updates(simulated):
    lines = [x for x in simulated.splitlines() if x.startswith("Inst ")]
    return sum(1 for x in lines if re.search(r"-security|Debian-Security", x))


def needs_reboot():
    if os.path.exists("/run/reboot-required"):
        return True
    out = run("needrestart", "-b", "-r", "l", "-k")
    m = re.search(r"NEEDRESTART-KSTA: (\d)", out or "")
    return int(m.group(1)) > 1 if m and m.group(1) != "0" else None if not m else False


def has_banner(text):
    """True when /etc/issue holds more than the distribution's own line."""
    if text is None:
        return None
    return len(re.sub(r"\\.", "", text).strip()) > 40


def sudo_without_password(texts):
    names = set()
    for line in "\n".join(texts).splitlines():
        m = re.match(r"\s*([%\w.-]+)\s+.*NOPASSWD:\s*ALL\b", line)
        if m:
            names.add(m.group(1))
    return sorted(names)


def sudoers():
    if os.geteuid() != 0:
        return None
    if not os.path.exists("/etc/sudoers"):
        return []
    files = ["/etc/sudoers", *sorted(glob.glob("/etc/sudoers.d/*"))]
    return sudo_without_password([read(f) or "" for f in files])


def encrypted_root():
    source = (run("findmnt", "-no", "SOURCE", "/") or "").strip()
    if not source.startswith("/dev/"):
        return None
    out = run("lsblk", "-nso", "TYPE", source)
    return None if out is None else "crypt" in out.split()


def usb_blocked():
    out = run("modprobe", "-n", "-v", "usb-storage")
    return None if out is None else bool(re.search(r"install /(usr/)?bin/(false|true)", out))


def rsyslog_remote():
    texts = [read(f) or "" for f in ["/etc/rsyslog.conf", *glob.glob("/etc/rsyslog.d/*.conf")]]
    return any(re.search(r"(?m)^[^#\n]*(\s@@?[\w\[]|omfwd)", t) for t in texts)


def parse_sshd(text):
    """Attributes from ``sshd -T`` output."""
    conf = {}
    for line in text.splitlines():
        key, _, value = line.partition(" ")
        conf.setdefault(key.lower(), []).append(value.strip())

    def one(key):
        return conf.get(key, [None])[0]

    def flag(key):
        value = one(key)
        return None if value is None else value == "yes"

    grace = one("logingracetime")
    root = one("permitrootlogin")
    out = {
        "listen_all_interfaces": any(
            a.startswith(("0.0.0.0:", "[::]:")) for a in conf.get("listenaddress", [])
        ),
        "banner": one("banner") not in (None, "none"),
        "login_grace_time": int(grace) if grace and grace.isdigit() else None,
        "host_based_authentication": flag("hostbasedauthentication"),
        "ignore_rhosts": flag("ignorerhosts"),
        "permit_root_login": "prohibit-password" if root == "without-password" else root,
        "permit_empty_passwords": flag("permitemptypasswords"),
        "allow_tcp_forwarding": one("allowtcpforwarding"),
        "gateway_ports": None if one("gatewayports") is None else one("gatewayports") != "no",
        "x11_forwarding": flag("x11forwarding"),
        "allow_agent_forwarding": flag("allowagentforwarding"),
    }
    if flag("passwordauthentication") is not None:
        out["password_authentication"] = bool(
            flag("passwordauthentication") or flag("kbdinteractiveauthentication")
        )
    return out


def host_facts(today):
    release = dict(re.findall(r'(?m)^(\w+)="?([^"\n]*)"?$', read("/etc/os-release") or ""))
    supported, lag = os_support(release.get("ID", ""), release.get("VERSION_ID", ""), today)
    virt = virtualisation()
    aslr = read("/proc/sys/kernel/randomize_va_space")
    nft, ipt = run("nft", "list", "ruleset"), run("iptables", "-S")
    updates = run("apt-get", "-s", "-o", "Debug::NoLocking=1", "dist-upgrade")
    periodic = run("apt-config", "dump", "APT::Periodic::Unattended-Upgrade")
    audit = run("auditctl", "-l")
    clock = run("timedatectl", "show", "-p", "NTPSynchronized", "--value")
    shipper = active(SHIPPERS)
    attrs = {
        "virtualisation": virt,
        "os": release.get("PRETTY_NAME"),
        "os_supported": supported,
        "os_release_lag": lag,
        "bits": 64 if platform.machine().endswith("64") else 32,
        "aslr": int(aslr) if aslr else None,
        "firewall_inbound_default_deny": firewall(nft, ipt, "INPUT"),
        "firewall_outbound_default_deny": firewall(nft, ipt, "OUTPUT"),
        "antivirus_active": active(ANTIVIRUS),
        "edr_active": active(EDR),
        "application_control_enforced": active(("fapolicyd",)),
        "security_updates_pending": None if updates is None else security_updates(updates),
        "reboot_required": needs_reboot(),
        "automatic_updates": None if periodic is None else '"1"' in periodic,
        "logs_forwarded": None if shipper is None else shipper or rsyslog_remote(),
        "process_execution_logged": "execve" in audit if audit is not None else None,
        "time_synchronised": None if clock is None else clock.strip() == "yes",
        "login_banner": has_banner(read("/etc/issue")),
        "sudo_without_password": sudoers(),
    }
    if (
        attrs["process_execution_logged"] is None
        and shutil.which("auditctl", path="/usr/sbin:/sbin") is None
    ):
        attrs["process_execution_logged"] = False
    if virt != "container":
        attrs["secure_boot"] = secure_boot()
        enforce = read("/sys/module/module/parameters/sig_enforce")
        lockdown = read("/sys/kernel/security/lockdown") or ""
        locked = "[integrity]" in lockdown or "[confidentiality]" in lockdown
        attrs["module_signatures_enforced"] = (
            None if enforce is None else enforce[0] == "Y" or locked
        )
        attrs["root_filesystem_encrypted"] = encrypted_root()
        attrs["usb_storage_blocked"] = usb_blocked()
    return attrs


def main():
    now = dt.datetime.now(dt.UTC)
    host = platform.node().split(".")[0]
    attrs = host_facts(now.date().isoformat())
    assets = [{"id": f"host:{host}", "kind": "linux-host", "name": host, "attributes": attrs}]
    sshd = run("sshd", "-T")
    if sshd:
        assets.append(
            {
                "id": f"sshd:{host}",
                "kind": "sshd",
                "name": f"SSH on {host}",
                "attributes": parse_sshd(sshd),
            }
        )
    for a in assets:
        a["attributes"] = {k: v for k, v in a["attributes"].items() if v is not None}
        a["source"] = "ismkit linux collector"
    doc = {
        "schema": "ismkit.facts/1",
        "collected_at": now.isoformat(timespec="seconds"),
        "assets": assets,
    }
    print(json.dumps(doc, indent=1))


if __name__ == "__main__":
    main()
