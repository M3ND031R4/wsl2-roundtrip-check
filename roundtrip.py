"""Teste de integridade de um arquivo ao passar do Windows ao WSL2 e voltar."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import tempfile
import uuid

TEXT = "Estação, água e açafrão.\nSegunda linha, com café.\n"
DATA = TEXT.encode("utf-8")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def require(condition, label):
    if not condition:
        raise ValueError(label)


def decode(raw):
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16")
    return raw.decode("utf-16-le" if b"\0" in raw else "utf-8-sig")


def distro_record(listing, name):
    require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", name), "nome")
    require(not name.lower().startswith(("docker-desktop", "podman-machine", "rancher-desktop")), "serviço")
    rows = [s.strip().lstrip("*").split() for s in decode(listing).splitlines()]
    matches = [r for r in rows if r and r[0] == name]
    require(len(matches) == 1 and len(matches[0]) >= 3 and matches[0][-1] == "2", "versão da distribuição")
    return " ".join(matches[0])


def verify(kernel, uid, inside, returned):
    checks = {
        "kernel_wsl2": bool(re.search(r"Linux .*microsoft.*WSL2", kernel, re.I)),
        "uid_nonzero": uid.isdecimal() and int(uid) > 0,
        "linux_sha256": inside == sha(DATA),
        "windows_sha256": sha(returned) == sha(DATA),
        "utf8": returned.decode("utf-8", "replace") == TEXT,
        "lf": returned.count(b"\n") == 2 and returned.endswith(b"\n") and b"\r" not in returned,
    }
    require(all(checks.values()), ", ".join(k for k, v in checks.items() if not v))
    return checks


def selftest():
    example = "* Ubuntu-24.04  Running   2\n"
    for codec in ("utf-8", "utf-16", "utf-16-le"):
        distro_record(example.encode(codec), "Ubuntu-24.04")
    kernel = "Linux 6.6.0-microsoft-standard-WSL2 x86_64"
    verify(kernel, "1000", sha(DATA), DATA)
    cases = {
        "wsl1": (distro_record, (example.replace("   2", "   1").encode(), "Ubuntu-24.04")),
        "partial": (distro_record, (example.encode(), "Ubuntu")),
        "duplicate": (distro_record, ((example * 2).encode(), "Ubuntu-24.04")),
        "service": (distro_record, (b"docker-desktop Running 2", "docker-desktop")),
        "option": (distro_record, (example.encode(), "--help")),
        "kernel": (verify, ("Linux native x86_64", "1000", sha(DATA), DATA)),
        "root": (verify, (kernel, "0", sha(DATA), DATA)),
        "inner": (verify, (kernel, "1000", "0" * 64, DATA)),
        "empty": (verify, (kernel, "1000", sha(DATA), b"")),
        "crlf": (verify, (kernel, "1000", sha(DATA), DATA.replace(b"\n", b"\r\n"))),
        "encoding": (verify, (kernel, "1000", sha(DATA), TEXT.encode("latin-1"))),
        "missing_lf": (verify, (kernel, "1000", sha(DATA), DATA[:-1])),
    }
    rejected = []
    for label, (fn, args) in cases.items():
        try:
            fn(*args)
        except ValueError:
            rejected.append(label)
        else:
            raise AssertionError(label)
    return {"positive": 4, "rejected": rejected, "expected_sha256": sha(DATA)}


def wsl(*args, stdin=b""):
    env = dict(os.environ, WSL_UTF8="1")
    p = subprocess.run(["wsl.exe", *args], input=stdin, capture_output=True, timeout=90, env=env)
    if p.returncode:
        print("WSL_EXIT", p.returncode, args[0], flush=True)
        for buf in (p.stdout, p.stderr):
            msg = decode(buf) if buf else ""
            print("WSL_DIAGNOSTIC", re.findall(r"(?:0x[0-9a-fA-F]+|Wsl/[A-Za-z0-9_/-]+)", msg)[:3])
        raise RuntimeError("WSL")
    return p.stdout


def run(name, user):
    require(platform.system() == "Windows", "sistema")
    require(re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", user) and user != "root", "usuário")
    version = decode(wsl("--version")).strip().splitlines()[0]
    listing = distro_record(wsl("--list", "--verbose"), name)

    def guest(*args, stdin=b""):
        return wsl("--distribution", name, "--user", user, "--cd", "/tmp", "--exec", *args, stdin=stdin)

    kernel = guest("uname", "-srm").decode().strip()
    uid = guest("id", "-u").decode().strip()
    require(uid.isdecimal() and int(uid) > 0, "sessão WSL elevada")
    os_info = guest("cat", "/etc/os-release").decode().splitlines()
    os_name = next(s.split("=", 1)[1].strip('"') for s in os_info if s.startswith("PRETTY_NAME="))
    with tempfile.TemporaryDirectory(prefix="roundtrip-") as folder:
        src = Path(folder) / "original.txt"
        dst = Path(folder) / "returned.txt"
        src.write_bytes(DATA)
        before = sha(src.read_bytes())
        require(before == sha(DATA), "origem alterada")
        print("SOURCE_SHA256", before, flush=True)
        tmp = "/tmp/roundtrip-" + uuid.uuid4().hex
        guest("mkdir", "-m", "700", "--", tmp)
        target = tmp + "/copy.txt"
        echo = guest("tee", "--", target, stdin=src.read_bytes())
        require(echo == DATA, "eco")
        inside = guest("sha256sum", "--", target).decode().split()[0]
        dst.write_bytes(guest("cat", "--", target))
        result = dst.read_bytes()
        checks = verify(kernel, uid, inside, result)
        require(sha(src.read_bytes()) == before, "original alterado")
        guest("unlink", "--", target)
        guest("rmdir", "--", tmp)
        return {
            "windows": platform.version(), "python": platform.python_version(),
            "wsl": version, "distro": listing, "os": os_name, "uid": uid,
            "kernel": kernel, "original": src.read_bytes().decode("utf-8"),
            "returned": result.decode("utf-8"), "bytes": len(result),
            "hashes": [before, inside, sha(result)], "checks": checks,
            "version2": True, "original_unchanged": True, "echo_matches": True,
            "source_sha256": sha(Path(__file__).read_bytes()),
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--distro")
    parser.add_argument("--user")
    opt = parser.parse_args()
    if bool(opt.distro) != bool(opt.user):
        parser.error("Informe distribuição e usuário juntos.")
    if opt.distro:
        print("ROUNDTRIP_JSON", json.dumps(run(opt.distro, opt.user), sort_keys=True))
    else:
        print("SELFTEST_JSON", json.dumps(selftest(), sort_keys=True))
