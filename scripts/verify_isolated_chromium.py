"""Verify the inspection engine against a loopback fixture in a WSL Linux container."""

import json
import os
from pathlib import Path
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def inspect_fixture():
    from dynamic_agent import DynamicSecurityAgent

    interactions = {action: threading.Event() for action in ("click", "text", "scroll")}

    class Fixture(BaseHTTPRequestHandler):
        def do_GET(self):
            action = self.path.removeprefix("/preview-input/")
            if action in interactions:
                interactions[action].set()
                self.send_response(204)
                self.end_headers()
                return
            if self.path == "/":
                self.send_response(302)
                self.send_header("Location", "/ready")
                self.end_headers()
                return
            if self.path == "/next":
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(b'<!doctype html><h1>Next preview document</h1><input value="redact-fixture-value">')
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(
                b'<!doctype html><title>Fixture</title>'
                b'<h1>CyberXAI Chromium check</h1><script>document.title="Rendered fixture"</script>'
                b'<form action="//example.org/submit"><input type="password"><input TYPE="PASSWORD"></form>'
                b'<iframe style="display: none" srcdoc="Hidden"></iframe><iframe width="100" srcdoc="Visible"></iframe>'
                b'<p id="tick">0</p><script>let tick = 0; setInterval(() => { '
                b'document.querySelector("#tick").textContent = ++tick; }, 150);</script>'
                b'<button style="position:absolute;top:10px;left:10px" onclick="fetch(\'/preview-input/click\')">Click</button>'
                b'<input style="position:absolute;top:50px;left:10px" oninput="fetch(\'/preview-input/text\')">'
                b'<a href="/next" style="position:fixed;top:90px;left:10px">Next page</a>'
                b'<div style="height:1500px"></div><script>addEventListener("scroll", () => fetch("/preview-input/scroll"));</script>'
            )

        def log_message(self, *_):
            pass

    if os.getuid() == 0:
        raise RuntimeError("Chromium must run as an unprivileged user")
    if {name for _, name in socket.if_nameindex()} != {"lo"}:
        raise RuntimeError("The container must have only a loopback interface")

    with ThreadingHTTPServer(("127.0.0.1", 0), Fixture) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        agent = DynamicSecurityAgent(timeout_sec=5)
        try:
            result = agent.run_investigation(f"http://127.0.0.1:{server.server_port}/")
            verify_live_frames(f"http://127.0.0.1:{server.server_port}/ready", interactions)
        finally:
            agent.session.close()
            server.shutdown()
            thread.join()
    method = result["playwright_isolated_engine"]
    statuses = [hop["status"] for hop in result["redirect_chain"]]
    title = result["dom_profile"]["page_title"]
    if not method.startswith("Chromium") or statuses != [302, 200] or title != "Rendered fixture":
        raise RuntimeError(f"Sandboxed Chromium did not complete the fixture: {method}, {statuses}, {title}")
    profile = result["dom_profile"]
    if profile["external_form_hosts"] != ["example.org"] or profile["password_fields"] != 2 or profile["hidden_iframes"] != 1:
        raise RuntimeError("The inspection reported unexpected form, password, or iframe evidence")
    print(json.dumps({"browser": method, "redirects": statuses, "rendered_title": title, "network": "loopback only",
                      "external_form_hosts": profile["external_form_hosts"], "live_preview": "screencast, click, text, scroll, DOM navigation"}))


def verify_live_frames(url, interactions):
    agent = Path(__file__).with_name("dynamic_agent.py")
    with subprocess.Popen([sys.executable, str(agent), "--preview"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0) as worker:
        def read_packet(deadline):
            def read_exactly(size):
                data = bytearray()
                while len(data) < size:
                    if not select.select([worker.stdout], [], [], max(0, deadline - time.monotonic()))[0]:
                        raise RuntimeError("Timed out waiting for live preview evidence")
                    part = worker.stdout.read(size - len(data))
                    if not part:
                        raise RuntimeError("The live preview worker closed its output")
                    data.extend(part)
                return bytes(data)

            return read_exactly(int.from_bytes(read_exactly(4), "big"))

        def send_commands(commands):
            worker.stdin.write("".join(json.dumps(command) + "\n" for command in commands).encode("ascii"))

        try:
            send_commands([{"url": url}])
            images = []
            initial_dom = None
            deadline = time.monotonic() + 15
            while len(images) < 2 or initial_dom is None:
                packet = read_packet(deadline)
                if packet.startswith(b"\xff\xd8"):
                    if len(images) < 2:
                        images.append(packet)
                elif packet.startswith(b"{"):
                    initial_dom = json.loads(packet)
            if images[0] == images[1] or initial_dom["url"] != url or "CyberXAI Chromium check" not in initial_dom["html"]:
                raise RuntimeError("The live preview did not capture the changing page")
            commands = [
                {"type": "down", "x": 26, "y": 20}, {"type": "up", "x": 26, "y": 20},
                {"type": "down", "x": 40, "y": 60}, {"type": "up", "x": 40, "y": 60},
                {"type": "key", "key": "x"}, {"type": "wheel", "deltaX": 0, "deltaY": 400},
            ]
            send_commands(commands)
            for action, event in interactions.items():
                if not event.wait(5):
                    raise RuntimeError(f"The isolated page did not receive {action} input")
            send_commands([{"type": action, "x": 30, "y": 98} for action in ("down", "up")])
            deadline = time.monotonic() + 10
            while True:
                packet = read_packet(deadline)
                if packet.startswith(b"{"):
                    updated = json.loads(packet)
                    if updated["url"].endswith("/next"):
                        if "Next preview document" not in updated["html"] or "redact-fixture-value" in updated["html"]:
                            raise RuntimeError("The live DOM did not reflect the new page or included a form value")
                        break
        finally:
            worker.stdin.close()
            worker.stdin = None
            try:
                worker.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                worker.kill()
                raise


def run_container(site_packages, browsers, extra_libs=None, *, network_pid=None, entry=None, worker_args=()):
    if os.getuid() != 0:
        raise SystemExit("Run the Linux namespace launcher as root. It runs Chromium as UID 1000.")
    repo = Path(__file__).resolve().parents[1]
    entry = entry or Path(__file__).resolve()
    for path in (site_packages, browsers, extra_libs):
        if path is not None and not path.is_dir():
            raise SystemExit(f"Setup directory unavailable: {path}")

    launcher = r"""
set -eu
mount --make-rprivate /
mount -t tmpfs -o mode=755,nosuid,nodev tmpfs "$1"
root="$1"
mkdir -p "$root"/{app,proc,dev,dev/shm,tmp,home/check,usr/bin,usr/lib/x86_64-linux-gnu,usr/lib/python3.12,lib64,packages,browsers,extra,oldroot}
mkdir -p "$root"/{etc/fonts,usr/share/fonts,usr/share/fontconfig}
chmod 1777 "$root/tmp" "$root/dev/shm"
chown 1000:1000 "$root/home/check"
cp /usr/bin/python3.12 /usr/bin/env /usr/bin/umount /usr/sbin/chroot "$root/usr/bin/"
ln -s usr/lib "$root/lib"
ln -s /lib/x86_64-linux-gnu/ld-linux-x86-64.so.2 "$root/lib64/ld-linux-x86-64.so.2"
cp "$2" "$3" "$root/app/"

bind_readonly() {
    mount --bind "$1" "$2"
    mount -o remount,bind,ro,nosuid,nodev "$2"
}
bind_readonly /usr/lib/x86_64-linux-gnu "$root/usr/lib/x86_64-linux-gnu"
bind_readonly /usr/lib/python3.12 "$root/usr/lib/python3.12"
bind_readonly /etc/fonts "$root/etc/fonts"
bind_readonly /usr/share/fonts "$root/usr/share/fonts"
bind_readonly /usr/share/fontconfig "$root/usr/share/fontconfig"
bind_readonly "$4" "$root/packages"
bind_readonly "$5" "$root/browsers"
if [ -n "$6" ]; then bind_readonly "$6" "$root/extra"; fi
mount -t proc -o nosuid,nodev,noexec proc "$root/proc"
for device in null zero urandom; do
    touch "$root/dev/$device"
    mount --bind "/dev/$device" "$root/dev/$device"
done
if [ "$7" = 'filtered' ]; then
    mkdir -p "$root/etc/ssl/certs"
    cp /etc/ssl/certs/ca-certificates.crt "$root/etc/ssl/certs/"
    printf 'nameserver 10.0.2.3\n' > "$root/etc/resolv.conf"
else
    ip link set lo up
    test -z "$(ip route show default)"
fi
entry="${2##*/}"
shift 7
cd "$root"
pivot_root . oldroot
/usr/bin/umount -l /oldroot
exec /usr/bin/env -i HOME=/home/check PATH=/usr/bin:/bin PYTHONPATH=/packages PLAYWRIGHT_BROWSERS_PATH=/browsers LD_LIBRARY_PATH=/extra SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt /usr/bin/chroot --userspec=1000:1000 --groups=1000 / /usr/bin/python3.12 "/app/$entry" "$@"
"""
    namespace = ["unshare", "--mount", "--pid", "--fork", "--kill-child", "--ipc", "--uts"]
    if network_pid is None:
        namespace.append("--net")
    else:
        namespace[:0] = ["nsenter", "--target", str(network_pid), "--net"]
    with tempfile.TemporaryDirectory(prefix="cyberxai-container-") as root:
        subprocess.run(
            [
                *namespace, "bash", "-c", launcher, "chromium-check", root, str(entry),
                str(repo / "src/url_pipeline/dynamic_agent.py"), str(site_packages), str(browsers),
                str(extra_libs) if extra_libs else "", "filtered" if network_pid else "loopback",
                *(worker_args or ("--fixture",)),
            ],
            check=True, timeout=None if worker_args == ("--preview",) else 65,
        )


if __name__ == "__main__":
    if sys.argv[1:] == ["--fixture"]:
        inspect_fixture()
    else:
        import argparse

        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("site_packages", type=Path, help="Python 3.12 site-packages with Playwright, requests and beautifulsoup4")
        parser.add_argument("browsers", type=Path, help="Playwright browser directory")
        parser.add_argument("--extra-libs", type=Path, help="Optional directory with Chromium shared libraries")
        args = parser.parse_args()
        run_container(args.site_packages.resolve(), args.browsers.resolve(), args.extra_libs.resolve() if args.extra_libs else None)
