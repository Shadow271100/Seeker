"""Run bundled engines on loopback with isolated profile directories."""
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import time

root = Path(__file__).resolve().parents[2]
with tempfile.TemporaryDirectory(prefix="Seeker-engine-check-", dir="P:/AI") as temporary:
    test = Path(temporary)
    install = test / "Install"
    shutil.copytree(root / "release/1.0.0/vendor", install / "vendor")
    profile = test / "Profile"
    profile.mkdir()
    env = os.environ.copy()
    for name in ("USERPROFILE", "HOME", "APPDATA", "LOCALAPPDATA", "TEMP", "TMP", "XDG_CONFIG_HOME", "XDG_CACHE_HOME"):
        path = profile / name
        path.mkdir()
        env[name] = str(path)
    for engine in ("xray", "sing-box", "mihomo"):
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        executable = install / "vendor" / engine / (engine + ".exe")
        if engine == "xray":
            args = ["run", "-format", "json", "-config", "stdin:"]
            config = {"log": {"loglevel": "none"}, "inbounds": [{"listen": "127.0.0.1", "port": port, "protocol": "socks"}], "outbounds": [{"protocol": "freedom"}]}
        elif engine == "sing-box":
            args = ["run", "--disable-color", "-c", "stdin"]
            config = {"log": {"disabled": True}, "inbounds": [{"type": "socks", "listen": "127.0.0.1", "listen_port": port}], "outbounds": [{"type": "direct"}]}
        else:
            args = ["-d", str(install / "vendor/xray"), "-f", "-"]
            config = {"mode": "rule", "log-level": "silent", "listeners": [{"name": "local", "type": "mixed", "listen": "127.0.0.1", "port": port}], "rules": ["MATCH,DIRECT"]}
        process = subprocess.Popen([str(executable), *args], cwd=executable.parent, env=env,
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   creationflags=subprocess.CREATE_NO_WINDOW)
        try:
            process.stdin.write(json.dumps(config).encode())
            process.stdin.close()
            process.stdin = None
            ready = False
            for _ in range(100):
                if process.poll() is not None:
                    break
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                        ready = True
                        break
                except OSError:
                    time.sleep(0.1)
            if not ready:
                process.kill()
                out, err = process.communicate()
                raise RuntimeError(f"{engine} failed: {(out + err).decode(errors='replace')[:1000]}")
            print(engine, "loopback ready", flush=True)
        finally:
            if process.poll() is None:
                process.kill()
            process.wait()
    created = [str(p.relative_to(profile)) for p in profile.rglob("*") if p.is_file()]
    print("Files in redirected profile:", created, flush=True)
    if created:
        raise RuntimeError("Engine wrote files to redirected profile")
print("Temporary test directory removed:", not test.exists())
