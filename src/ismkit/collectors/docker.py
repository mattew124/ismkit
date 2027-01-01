"""Collect container facts from a Docker host. Standard library only; needs access to docker."""

import datetime as dt
import json
import platform
import subprocess

SOCKETS = ("docker.sock", "containerd.sock", "podman.sock")
HOST_PATHS = ("/", "/etc", "/root", "/var/lib", "/usr", "/boot", "/home")


def main_uid(pid):
    """The uid the container's main process really runs as, seen from the host."""
    try:
        with open(f"/proc/{pid}/status", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("Uid:"):
                    return int(line.split()[2])
    except OSError:
        pass
    return None


def container(info, uid):
    host = info.get("HostConfig") or {}
    mounts = info.get("Mounts") or []
    sources = [(str(m.get("Source", "")).rstrip("/") or "/", bool(m.get("RW"))) for m in mounts]
    options = host.get("SecurityOpt") or []
    return {
        "runs_as_root": None if uid is None else uid == 0,
        "privileged": bool(host.get("Privileged")),
        "no_new_privileges": any(
            o.startswith("no-new-privileges") and not o.endswith("false") for o in options
        ),
        "runtime_socket_mounted": any(
            s.endswith(SOCKETS) or s in ("/run", "/var/run") for s, _ in sources
        ),
        "host_root_mounted": any(rw and s in HOST_PATHS for s, rw in sources),
        "host_network": host.get("NetworkMode") == "host",
        "read_only_root": bool(host.get("ReadonlyRootfs")),
    }


def docker(*args):
    return subprocess.run(["docker", *args], capture_output=True, text=True, check=True).stdout  # noqa: S607


def main():
    host = platform.node().split(".")[0]
    ids = docker("ps", "-q").split()
    assets = []
    for info in json.loads(docker("inspect", *ids)) if ids else []:
        name = info["Name"].lstrip("/")
        attrs = container(info, main_uid((info.get("State") or {}).get("Pid")))
        assets.append(
            {
                "id": f"container:{host}/{name}",
                "kind": "container",
                "name": f"{name} on {host}",
                "source": "ismkit docker collector",
                "attributes": {k: v for k, v in attrs.items() if v is not None},
            }
        )
    now = dt.datetime.now(dt.UTC).isoformat(timespec="seconds")
    print(json.dumps({"schema": "ismkit.facts/1", "collected_at": now, "assets": assets}, indent=1))


if __name__ == "__main__":
    main()
