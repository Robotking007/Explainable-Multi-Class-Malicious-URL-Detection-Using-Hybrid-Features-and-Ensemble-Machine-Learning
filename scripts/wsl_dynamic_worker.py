"""Run a CyberXAI scan in a disposable WSL network and filesystem namespace."""

import json
import os
from pathlib import Path
import select
import subprocess
import sys


# IPv6 is disabled at the firewall, and slirp does not configure IPv6 routing.
# Its virtual DNS service is the only private address and port the worker can use.
RULES = """table inet cyberxai_worker {
    set blocked {
        type ipv4_addr
        flags interval
        elements = {
            0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8,
            168.63.129.16, 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24,
            192.0.2.0/24, 192.88.99.0/24, 192.168.0.0/16, 198.18.0.0/15,
            198.51.100.0/24, 203.0.113.0/24, 224.0.0.0/4, 240.0.0.0/4
        }
    }
    chain output {
        type filter hook output priority filter; policy drop;
        oifname "tap0" ip daddr 10.0.2.3 udp dport 53 accept
        oifname "tap0" ip daddr 10.0.2.3 tcp dport 53 accept
        ip daddr @blocked counter drop
        meta nfproto ipv6 counter drop
        oifname "tap0" meta nfproto ipv4 tcp dport { 80, 443 } accept
    }
}
"""


def scan():
    from dynamic_agent import DynamicSecurityAgent

    url = json.load(sys.stdin)["url"]
    agent = DynamicSecurityAgent(timeout_sec=7)
    try:
        return agent.run_investigation(url)
    finally:
        agent.session.close()


def verify():
    import threading
    from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

    import requests
    from playwright.sync_api import Error, sync_playwright

    hits = []

    class PrivateFixture(SimpleHTTPRequestHandler):
        def do_GET(self):
            hits.append(self.path)
            self.send_response(204)
            self.end_headers()

    with ThreadingHTTPServer(("127.0.0.1", 0), PrivateFixture) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        private = f"http://127.0.0.1:{server.server_port}/private"
        redirect = "http://example.com/cyberxai-redirect-fixture"

        class RedirectFixture(requests.adapters.BaseAdapter):
            def send(self, request, **kwargs):
                response = requests.Response()
                response.status_code = 302
                response.headers["Location"] = private
                response.url = request.url
                response.request = request
                response._content = b""
                response._content_consumed = True
                return response

            def close(self):
                pass

        try:
            with requests.Session() as session:
                session.mount(redirect, RedirectFixture())
                public = session.get("https://example.com", timeout=8)
                public.raise_for_status()
                for target in (private, redirect):
                    try:
                        session.get(target, timeout=2)
                    except requests.ConnectionError:
                        continue
                    raise RuntimeError("Requests reached the private fixture")

            with sync_playwright() as playwright:
                browser = playwright.chromium.launch(headless=True, chromium_sandbox=True)
                try:
                    page = browser.new_page()
                    response = page.goto("https://example.com", timeout=10000)
                    if response is None or response.status != 200 or page.title() != "Example Domain":
                        raise RuntimeError("Chromium did not load the public fixture")
                    page.route(redirect, lambda route: route.fulfill(status=302, headers={"location": private}))
                    for target in (private, redirect):
                        try:
                            page.goto(target, timeout=2500)
                        except Error:
                            continue
                        raise RuntimeError("Chromium reached the private fixture")
                finally:
                    browser.close()
        finally:
            server.shutdown()
            thread.join()
        if hits:
            raise RuntimeError("The private fixture received a request")

    return {"public_https": "Chromium and Requests", "private_http": "direct and 302 blocked"}


def run_worker(action):
    from verify_isolated_chromium import run_container

    if os.getuid() != 0:
        raise SystemExit("The namespace launcher requires root in WSL")

    # Keep the namespace alive until the scan and all of its descendants have exited.
    with subprocess.Popen(
        ["unshare", "--net", "/usr/bin/python3", "-c", "import sys; print('ready', flush=True); sys.stdin.read()"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE,
    ) as namespace:
        if not select.select([namespace.stdout], [], [], 5)[0] or namespace.stdout.readline() != b"ready\n":
            raise RuntimeError("Could not start the worker network namespace")
        network_ns = f"/proc/{namespace.pid}/ns/net"
        if os.readlink(network_ns) == os.readlink("/proc/self/ns/net"):
            raise RuntimeError("Worker would share the WSL host network")

        enter = ["nsenter", "--target", str(namespace.pid), "--net"]
        subprocess.run(enter + ["ip", "link", "set", "lo", "up"], check=True)
        subprocess.run(enter + ["nft", "-f", "-"], input=RULES, text=True, check=True)
        reader, writer = os.pipe()
        with os.fdopen(reader, "rb") as ready, os.fdopen(writer, "wb") as signal:
            with subprocess.Popen(
                ["slirp4netns", "--configure", "--disable-host-loopback", "--enable-seccomp",
                 "--ready-fd", str(writer), str(namespace.pid), "tap0"],
                pass_fds=(writer,), stdout=sys.stderr,
            ) as network:
                signal.close()
                try:
                    if not select.select([ready], [], [], 8)[0] or not ready.read(1):
                        raise RuntimeError("Worker networking did not initialize")
                    run_container(
                        Path("/tmp/cyberxai-egress-verify/lib/python3.12/site-packages"),
                        Path("/tmp/cyberxai-egress-browsers"),
                        Path("/tmp/cyberxai-egress-libs/usr/lib/x86_64-linux-gnu"),
                        network_pid=namespace.pid, entry=Path(__file__).resolve(), worker_args=(action,),
                    )
                    if action == "--verify":
                        rules = subprocess.check_output(enter + ["nft", "-j", "list", "chain", "inet", "cyberxai_worker", "output"])
                        counters = [expr["counter"]["packets"] for item in json.loads(rules)["nftables"]
                                    for expr in item.get("rule", {}).get("expr", []) if "counter" in expr]
                        if not counters or counters[0] == 0:
                            raise RuntimeError("No private traffic was blocked by the kernel")
                finally:
                    network.terminate()


if __name__ == "__main__":
    (action,) = sys.argv[1:]
    if action not in ("--scan", "--verify", "--preview"):
        raise SystemExit("Use --scan, --verify, or --preview")
    if Path(__file__).resolve().parent == Path("/app") and os.getuid() != 0:
        if action == "--preview":
            import asyncio
            from dynamic_agent import stream_live_preview

            asyncio.run(stream_live_preview())
        else:
            print(json.dumps(verify() if action == "--verify" else scan()))
    else:
        run_worker(action)
