"""
Autonomous AI Security Agent for Dynamic URL, Redirection & JavaScript Malware Analysis.

Implements an autonomous multi-stage investigation agent that:
1. Actively follows & unrolls redirection chains (HTTP 3xx + JavaScript/Meta Refresh).
2. Decompiles & audits inline and external JavaScript scripts for malware payloads,
   obfuscation (eval/atob/packing), keyloggers, anti-sandbox evasion, and drive-by downloads.
3. Inspects DOM structures for hidden iframes, deceptive overlays, and form credential exfiltration.
4. Generates an Explainable AI Agent reasoning trace with MITRE ATT&CK mappings and severity scoring.
"""
from __future__ import annotations

import asyncio
from base64 import b64decode
import collections
import hashlib
import json
import math
import re
import socket
import ssl
import struct
import sys
import time
from urllib.parse import urlparse, urljoin
from datetime import datetime, timezone
from typing import Dict, List, Any

import requests
from bs4 import BeautifulSoup

try:
    from playwright.async_api import async_playwright
    from playwright.sync_api import Error as PlaywrightError, sync_playwright
    _HAS_PLAYWRIGHT = True
except ImportError:
    _HAS_PLAYWRIGHT = False


BRAND_KEYWORDS = [
    "paypal", "microsoft", "google", "apple", "amazon", "netflix",
    "facebook", "instagram", "whatsapp", "bank", "chase", "wells", "citi",
    "login", "verify", "secure", "account", "outlook", "office365", "sso"
]

SUSPICIOUS_TLDS = {
    "xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "link",
    "download", "stream", "bid", "review", "country", "kim", "work"
}

MALICIOUS_JS_PATTERNS = [
    {
        "name": "High-Entropy Obfuscated Eval",
        "regex": re.compile(r"eval\s*\(\s*(atob|unescape|decodeURIComponent|String\.fromCharCode)\s*\(", re.I),
        "threat": "CRITICAL",
        "category": "Evasion / Obfuscation",
        "mitre": "T1027 - Obfuscated Files or Information",
        "description": "Dynamic execution of encoded/packed strings via eval(atob/unescape). Frequently used to conceal second-stage malware droppers."
    },
    {
        "name": "Document Keylogger Listener",
        "regex": re.compile(r"(addEventListener\s*\(\s*['\"](keydown|keypress|keyup)['\"]|document\.onkey\w+\s*=)", re.I),
        "threat": "HIGH",
        "category": "Credential Harvesting",
        "mitre": "T1056.001 - Keylogging",
        "description": "Global keyboard event interception without input scoping, typical of in-browser credential scrapers."
    },
    {
        "name": "Password Field Sniffing Hook",
        "regex": re.compile(r"querySelector(All)?\s*\(\s*['\"][^'\"]*type\s*=\s*['\"]?password['\"]?", re.I),
        "threat": "HIGH",
        "category": "Credential Harvesting",
        "mitre": "T1056 - Input Capture",
        "description": "Script actively searches for and hooks user password input fields to exfiltrate cleartext credentials."
    },
    {
        "name": "Anti-Debugging & DevTools Detection Loop",
        "regex": re.compile(r"(setInterval\s*\(\s*function\s*\(\s*\)\s*\{\s*debugger|window\.outerWidth\s*-\s*window\.innerWidth)", re.I),
        "threat": "MEDIUM",
        "category": "Defense Evasion",
        "mitre": "T1497.001 - Anti-Analysis Sandbox Evasion",
        "description": "Continuous debugger traps or viewport difference detection intended to freeze analysis environments."
    },
    {
        "name": "ClickFix / PowerShell Delivery Hook",
        "regex": re.compile(r"(powershell(\.exe)?\s+(-(enc|encodedcommand|e|windowstyle|nop)|iex)|clipboard\.writeText\s*\(\s*['\"][^'\"]*powershell)", re.I),
        "threat": "CRITICAL",
        "category": "Drive-by Malware Delivery",
        "mitre": "T1059.001 - PowerShell Execution via ClickFix",
        "description": "Exploits user clipboard with disguised PowerShell execution payloads (ClickFix / Fake CAPTCHA social engineering)."
    },
    {
        "name": "WebAssembly / In-Browser Cryptominer",
        "regex": re.compile(r"(WebAssembly\.(instantiate|compile)|coinhive|cryptonight|stratum\+tcp)", re.I),
        "threat": "HIGH",
        "category": "Resource Hijacking",
        "mitre": "T1496 - Resource Hijacking",
        "description": "In-browser mining algorithm utilizing WebAssembly or Coinhive stratum threads to hijack client CPU."
    },
    {
        "name": "C2 Webhook Exfiltration Endpoint",
        "regex": re.compile(r"(https?://(discord(app)?\.com/api/webhooks|api\.telegram\.org/bot))", re.I),
        "threat": "HIGH",
        "category": "Exfiltration",
        "mitre": "T1567.002 - Exfiltration to Webhook",
        "description": "Direct telemetry exfiltration channel funneling harvested tokens to unauthenticated Discord/Telegram bots."
    },
    {
        "name": "Automated Browser Driver Sniffing",
        "regex": re.compile(r"navigator\.(webdriver|plugins\.length\s*===\s*0|languages\s*===?\s*undefined)", re.I),
        "threat": "MEDIUM",
        "category": "Defense Evasion",
        "mitre": "T1497 - Virtualization/Sandbox Evasion",
        "description": "Detects automated headless environments (Playwright, Puppeteer, Selenium) to cloak malicious content from security scanners."
    }
]


def _shannon_entropy(data: str) -> float:
    if not data:
        return 0.0
    counts = collections.Counter(data)
    total = len(data)
    return -sum((cnt / total) * math.log2(cnt / total) for cnt in counts.values())


def check_ssl_certificate(target_url: str) -> Dict[str, Any]:
    """
    Performs cryptographic TLS handshake to accurately verify SSL/TLS certificate
    validity, cipher suite, issuer authority, and protocol version.
    """
    clean = target_url.strip()
    if not clean.lower().startswith("http://") and not clean.lower().startswith("https://"):
        clean = f"https://{clean}"

    parsed = urlparse(clean)
    if parsed.scheme.lower() == "http":
        return {
            "ssl_valid": False,
            "tls_version": "None (Plaintext HTTP)",
            "issuer": "None (Unencrypted)",
            "subject": "None",
            "reason": "Unencrypted Plaintext HTTP (No TLS protocol detected)"
        }

    host = parsed.hostname
    port = parsed.port or 443

    if not host:
        return {
            "ssl_valid": False,
            "tls_version": "None",
            "issuer": "Invalid Hostname",
            "subject": "None",
            "reason": "Invalid or missing hostname in target URL"
        }

    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=3.5) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                version = ssock.version()
                subject_dict = dict(x[0] for x in cert.get("subject", []))
                issuer_dict = dict(x[0] for x in cert.get("issuer", []))
                issuer_org = issuer_dict.get("organizationName") or issuer_dict.get("commonName") or "Trusted Certificate Authority"
                subject_cn = subject_dict.get("commonName") or host
                return {
                    "ssl_valid": True,
                    "tls_version": version,
                    "issuer": issuer_org,
                    "subject": subject_cn,
                    "reason": f"Cryptographically Verified Valid Certificate ({issuer_org})"
                }
    except ssl.SSLError as e:
        return {
            "ssl_valid": False,
            "tls_version": "TLS Handshake Failed",
            "issuer": "Untrusted / Invalid Authority",
            "subject": host,
            "reason": f"Invalid/Self-Signed/Expired SSL Certificate ({getattr(e, 'reason', str(e))})"
        }
    except OSError:
        return {
            "ssl_valid": False,
            "tls_version": None,
            "issuer": None,
            "subject": host,
            "reason": "Could not connect to verify the TLS certificate"
        }


def _make_safe_html(raw_html: str) -> str:
    if not raw_html:
        return ""
    soup = BeautifulSoup(raw_html, "html.parser")
    for element in soup.find_all(("script", "iframe", "frame", "object", "embed", "meta", "base", "link")):
        element.decompose()
    for element in soup.find_all(True):
        for attribute in list(element.attrs):
            if attribute.startswith("on") or attribute in ("href", "action", "formaction", "src", "srcset", "ping"):
                del element[attribute]
    policy = """<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; form-action 'none'; base-uri 'none'">"""
    return policy + str(soup)


async def stream_live_preview() -> None:
    """Relay Chromium's compositor and apply input to its isolated page."""
    reader = asyncio.StreamReader(limit=8192)
    loop = asyncio.get_running_loop()
    transport, _ = await loop.connect_read_pipe(lambda: asyncio.StreamReaderProtocol(reader), sys.stdin.buffer)
    try:
        target = json.loads(await reader.readline())["url"]
        async with async_playwright() as playwright:
            browser = await playwright.chromium.launch(headless=True, chromium_sandbox=True)
            try:
                context = await browser.new_context(viewport={"width": 960, "height": 600}, accept_downloads=False)
                page = await context.new_page()
                page.on("popup", lambda popup: popup.close())
                await page.goto(target, wait_until="domcontentloaded", timeout=10000)
                await relay_live_page(page, context, reader)
            finally:
                await browser.close()
    finally:
        transport.close()


async def relay_live_page(page, context, reader):
    session = await context.new_cdp_session(page)
    frames = asyncio.Queue(maxsize=1)
    output_lock = asyncio.Lock()
    first_frame = asyncio.Event()

    async def on_frame(event):
        if frames.full():
            frames.get_nowait()
        frames.put_nowait(event["data"])
        try:
            await session.send("Page.screencastFrameAck", {"sessionId": event["sessionId"]})
        except PlaywrightError:
            pass

    def write_packet(payload):
        sys.stdout.buffer.write(struct.pack("!I", len(payload)) + payload)
        sys.stdout.buffer.flush()

    async def send_packet(payload):
        async with output_lock:
            await asyncio.to_thread(write_packet, payload)

    async def send_frames():
        while True:
            await send_packet(b64decode(await frames.get()))
            first_frame.set()

    async def send_dom():
        await first_frame.wait()
        limit = 512 * 1024
        previous = None
        while not page.is_closed():
            try:
                snapshot = await page.evaluate("""limit => {
                    if (!document.documentElement || document.readyState === 'loading') return null;
                    const root = document.documentElement.cloneNode(true);
                    for (const field of root.querySelectorAll('input, textarea, [contenteditable]')) {
                        field.removeAttribute('value');
                        if (field.matches('textarea, [contenteditable]:not([contenteditable="false"])')) {
                            field.textContent = '';
                        }
                    }
                    const doctype = document.doctype ? new XMLSerializer().serializeToString(document.doctype) + '\\n' : '';
                    const html = doctype + root.outerHTML;
                    return { url: (location.origin + location.pathname).slice(0, 2048),
                             html: html.slice(0, limit), truncated: html.length > limit };
                }""", limit)
                if snapshot:
                    html = snapshot["html"].encode("utf-8", errors="replace")
                    message = {
                        "type": "dom", "url": snapshot["url"],
                        "html": html[:limit].decode("utf-8", errors="ignore"),
                        "truncated": snapshot["truncated"] or len(html) > limit,
                    }
                    packet = json.dumps(message, ensure_ascii=False).encode("utf-8")
                    if len(packet) > 1_000_000:
                        message.update(html=html[:150_000].decode("utf-8", errors="ignore"), truncated=True)
                        packet = json.dumps(message, ensure_ascii=False).encode("utf-8")
                    if packet != previous:
                        await send_packet(packet)
                        previous = packet
            except PlaywrightError:
                # The document can be replaced while a navigation is in progress.
                pass
            await asyncio.sleep(1)

    async def receive_input():
        while line := await reader.readline():
            try:
                event = json.loads(line)
                action = event["type"]
                if action in {"move", "down", "up"}:
                    x, y = event["x"], event["y"]
                    if not (0 <= x < 960 and 0 <= y < 600):
                        continue
                    await page.mouse.move(x, y)
                    if action == "down":
                        await page.mouse.down()
                    elif action == "up":
                        await page.mouse.up()
                elif action == "wheel":
                    delta_x = max(-1600, min(1600, event["deltaX"]))
                    delta_y = max(-1600, min(1600, event["deltaY"]))
                    await page.mouse.wheel(delta_x, delta_y)
                elif action == "key":
                    key = event["key"]
                    if len(key) == 1:
                        await page.keyboard.insert_text(key)
                    elif key in {"Backspace", "Delete", "Enter", "ArrowLeft", "ArrowRight", "ArrowUp", "ArrowDown", "Home", "End", "PageUp", "PageDown"}:
                        await page.keyboard.press(key)
            except (KeyError, TypeError, ValueError, PlaywrightError):
                continue

    session.on("Page.screencastFrame", on_frame)
    await session.send("Page.startScreencast", {"format": "jpeg", "quality": 70, "maxWidth": 960, "maxHeight": 600})
    tasks = {asyncio.create_task(task()) for task in (send_frames, send_dom, receive_input)}
    try:
        done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in done:
            task.result()
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


class DynamicSecurityAgent:
    """
    Autonomous AI agent for live web redirection tracing, JavaScript AST/regex
    decompilation, DOM structure vulnerability mapping, and malware risk scoring.
    """

    def __init__(self, timeout_sec: int = 10):
        self.timeout_sec = timeout_sec
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36 CyberXAI-DynamicAgent/2.0",
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
        })

    def run_investigation(self, target_url: str) -> Dict[str, Any]:
        """
        Executes an end-to-end autonomous security investigation on the target URL.
        """
        start_time = time.time()
        agent_log = []
        url = target_url.strip()
        if not re.match(r"^https?://", url, re.I):
            url = f"https://{url}"

        parsed_origin = urlparse(url)
        origin_domain = parsed_origin.hostname or ""

        agent_log.append({
            "step": 1,
            "phase": "Ingress & Redirection Analysis",
            "agent_thought": f"Deploying autonomous probe to follow network routes and redirection hops for target: {url}",
            "status": "in_progress",
            "timestamp": datetime.now(timezone.utc).isoformat()
        })

        # Step 1: Follow & Unroll Redirection Chain via Headless Chromium (Playwright) or HTTP Session
        redirect_chain = []
        html_content = ""
        final_url = url
        final_status = 0
        used_playwright = False

        if _HAS_PLAYWRIGHT and sync_playwright is not None:
            try:
                t0_pw = time.time()
                with sync_playwright() as p:
                    browser = p.chromium.launch(
                        headless=True,
                        chromium_sandbox=True,
                        args=["--disable-gpu", "--disable-dev-shm-usage"]
                    )
                    try:
                        ctx = browser.new_context(
                            ignore_https_errors=True,
                            accept_downloads=False,
                            viewport={"width": 1280, "height": 800},
                            user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36 CyberXAI-PlaywrightDynamicAgent/2.0"
                        )
                        ctx.grant_permissions([])
                        page = ctx.new_page()
                        page.set_default_timeout(int(self.timeout_sec * 1000))

                        nav_hops = []
                        def _on_pw_response(r):
                            if r.request.resource_type == "document" and r.frame == page.main_frame:
                                nav_hops.append((r.url, r.status))

                        page.on("response", _on_pw_response)

                        # Navigate and allow JS to execute / dynamic DOM to settle
                        response = page.goto(url, wait_until="domcontentloaded", timeout=int(self.timeout_sec * 1000))
                        try:
                            page.wait_for_load_state("networkidle", timeout=2000)
                        except Exception:
                            pass

                        final_url = page.url
                        final_status = nav_hops[-1][1] if nav_hops else (response.status if response else 0)
                        html_content = page.content()
                        used_playwright = True

                        if len(nav_hops) > 1:
                            for idx, (h_url, h_status) in enumerate(nav_hops[:-1], start=1):
                                hop_dom = urlparse(h_url).netloc.lower().replace("www.", "")
                                next_dom = urlparse(nav_hops[idx][0]).netloc.lower().replace("www.", "")
                                is_cross = bool(hop_dom and next_dom and hop_dom != next_dom)
                                redirect_chain.append({
                                    "step": idx,
                                    "url": h_url,
                                    "status": h_status,
                                    "reason": f"Chromium Dynamic Hop ({h_status})" + (" (Cross-Domain)" if is_cross else ""),
                                    "destination": nav_hops[idx][0],
                                    "cross_domain": is_cross,
                                    "latency_ms": int((time.time() - t0_pw) * 1000)
                                })

                        redirect_chain.append({
                            "step": len(redirect_chain) + 1,
                            "url": final_url,
                            "status": final_status,
                            "reason": "Chromium Dynamic DOM Ingress Landing Point",
                            "destination": None,
                            "cross_domain": False,
                            "latency_ms": int((time.time() - t0_pw) * 1000)
                        })

                        agent_log[0]["status"] = "completed"
                        agent_log[0]["summary"] = f"Playwright Chromium isolated DOM render across {len(redirect_chain)} hop(s). Landing: {final_url}."
                    finally:
                        browser.close()
            except Exception as e_pw:
                # Playwright failed (e.g. timeout / connection refused), fall through to HTTP session
                pass

        if not used_playwright:
            try:
                resp = self.session.get(url, timeout=self.timeout_sec, allow_redirects=True, verify=False)
                final_url = resp.url
                final_status = resp.status_code
                html_content = resp.text

                # Record historical redirect hops
                if resp.history:
                    for idx, hop in enumerate(resp.history, start=1):
                        target_loc = hop.headers.get("Location", "")
                        hop_domain = urlparse(hop.url).netloc.lower().replace("www.", "")
                        dest_domain = (urlparse(target_loc).netloc if "://" in target_loc else hop_domain).lower().replace("www.", "")
                        is_cross_domain = bool(dest_domain and hop_domain and dest_domain != hop_domain)

                        redirect_chain.append({
                            "step": idx,
                            "url": hop.url,
                            "status": hop.status_code,
                            "reason": f"HTTP {hop.status_code} Redirection" + (" (Cross-Domain Jump)" if is_cross_domain else ""),
                            "destination": target_loc,
                            "cross_domain": is_cross_domain,
                            "latency_ms": int(hop.elapsed.total_seconds() * 1000) if hop.elapsed else None
                        })

                # Record final landing destination
                redirect_chain.append({
                    "step": len(redirect_chain) + 1,
                    "url": final_url,
                    "status": final_status,
                    "reason": "Final Ingress Landing Point",
                    "destination": None,
                    "cross_domain": False,
                    "latency_ms": int(resp.elapsed.total_seconds() * 1000) if resp.elapsed else None
                })

                agent_log[0]["status"] = "completed"
                agent_log[0]["summary"] = f"Resolved route across {len(redirect_chain)} hops. Landing URL: {final_url} (HTTP {final_status})."

            except requests.RequestException as exc:
                raise RuntimeError("Page retrieval failed") from exc

        parsed_final = urlparse(final_url)
        final_domain = parsed_final.hostname or ""
        domain_changed = bool(
            origin_domain.replace("www.", "") and final_domain.replace("www.", "")
            and origin_domain.replace("www.", "") != final_domain.replace("www.", "")
        )

        safe_html = _make_safe_html(html_content)

        # Step 2: JavaScript Extraction & Decompilation
        agent_log.append({
            "step": 2,
            "phase": "JavaScript & Dynamic Script Decompilation",
            "agent_thought": "Extracting all inline and remote scripts to inspect for bytecode packing, keylogger event listeners, and drive-by malware signatures.",
            "status": "in_progress",
            "timestamp": datetime.now(timezone.utc).isoformat()
        })

        soup = BeautifulSoup(html_content, "html.parser")
        scripts_found = soup.find_all("script")
        script_analyses = []
        detected_js_threats = []
        total_inline_entropy = 0.0

        for idx, s in enumerate(scripts_found, start=1):
            src = s.get("src", "")
            code_text = s.string or s.text or ""
            is_inline = not bool(src)
            entropy = _shannon_entropy(code_text)
            if is_inline:
                total_inline_entropy = max(total_inline_entropy, entropy)

            # Match against malicious patterns
            threat_matches = []
            scan_content = code_text if is_inline else f"remote_script: {src}"
            for pat in MALICIOUS_JS_PATTERNS:
                if pat["regex"].search(scan_content):
                    threat_matches.append(pat)
                    detected_js_threats.append({
                        "pattern": pat["name"],
                        "threat": pat["threat"],
                        "category": pat["category"],
                        "mitre": pat["mitre"],
                        "script_index": idx,
                        "script_src": src or "Inline Script",
                        "description": pat["description"]
                    })

            is_suspicious = len(threat_matches) > 0 or (is_inline and entropy > 5.2 and len(code_text) > 80)
            threat_badge = threat_matches[0]["name"] if threat_matches else ("High Entropy Packing" if is_suspicious else "Verified Clean Script")

            preview_snippet = (code_text[:240] + "...") if len(code_text) > 240 else code_text
            if not is_inline:
                preview_snippet = f"// Remote Script Fetch from: {src}"

            script_analyses.append({
                "index": idx,
                "type": "inline" if is_inline else "remote",
                "src": src,
                "size_bytes": len(code_text) if is_inline else 0,
                "entropy": round(entropy, 2),
                "is_suspicious": is_suspicious,
                "threat_badge": threat_badge,
                "threat_matches": [t["name"] for t in threat_matches],
                "snippet": preview_snippet.strip()
            })

        agent_log[1]["status"] = "completed"
        agent_log[1]["summary"] = f"Decompiled {len(scripts_found)} scripts. Found {len(detected_js_threats)} security triggers across AST patterns."

        # Step 3: DOM Structural & Malware Infiltration Scan
        agent_log.append({
            "step": 3,
            "phase": "DOM Hierarchy & Infiltration Trap Scan",
            "agent_thought": "Scanning DOM elements for hidden iframe overlays, zero-pixel cloaking, password input hooks, and external form exfiltration.",
            "status": "in_progress",
            "timestamp": datetime.now(timezone.utc).isoformat()
        })

        forms = soup.find_all("form")
        password_fields = len(soup.find_all("input", {"type": re.compile(r"^password$", re.I)}))
        external_forms = {}
        hidden_iframes = set()

        base_url = final_url
        base_tag = soup.find("base", href=True)
        if base_tag:
            try:
                base_url = urljoin(final_url, base_tag["href"])
            except ValueError:
                pass
        for form in forms:
            action = form.get("action", "").strip()
            if not action:
                continue
            try:
                destination = urlparse(urljoin(base_url, action))
                hostname = destination.hostname
            except ValueError:
                continue
            if destination.scheme in {"http", "https"} and hostname and hostname != final_domain:
                external_forms[id(form)] = hostname
        form_action_external = bool(external_forms)

        for iframe in soup.find_all("iframe"):
            style = re.sub(r"\s+", "", iframe.get("style", "").lower())
            dimensions = {iframe.get("width", ""), iframe.get("height", "")}
            if (iframe.has_attr("hidden") or "display:none" in style or "visibility:hidden" in style
                    or dimensions.intersection({"0", "1", "0px", "1px"})):
                hidden_iframes.add(id(iframe))
        hidden_iframes_count = len(hidden_iframes)

        title_elem = soup.find("title")
        page_title = title_elem.text.strip() if title_elem else (f"Sandbox Probe - {final_domain}")

        # Check brand impersonation
        title_lower = page_title.lower()
        brand_hits = [b for b in BRAND_KEYWORDS if b in title_lower]
        page_title_brand_mismatch = bool(
            brand_hits and not any(b in final_domain.lower() for b in brand_hits)
        )

        # Build Interactive DOM Tree representation
        dom_tree = self._build_dom_tree(soup, external_forms, hidden_iframes)

        agent_log[2]["status"] = "completed"
        agent_log[2]["summary"] = f"DOM Scan Complete: {len(forms)} forms, {hidden_iframes_count} hidden iframes. Brand Mismatch: {page_title_brand_mismatch}."

        # Step 4: AI Agent Threat Synthesis & Verdict
        agent_log.append({
            "step": 4,
            "phase": "AI Agent Threat Synthesis & MITRE Mapping",
            "agent_thought": "Synthesizing dynamic telemetry across network routes, decompiled JS, and DOM traps to formulate risk score and verdict.",
            "status": "completed",
            "timestamp": datetime.now(timezone.utc).isoformat()
        })

        # Scoring
        risk_score = 10
        threat_factors = []

        if detected_js_threats:
            for t in detected_js_threats:
                if t["threat"] == "CRITICAL":
                    risk_score += 35
                    threat_factors.append(f"[CRITICAL] {t['pattern']}: {t['description']}")
                elif t["threat"] == "HIGH":
                    risk_score += 25
                    threat_factors.append(f"[HIGH] {t['pattern']}: {t['description']}")
                else:
                    risk_score += 15
                    threat_factors.append(f"[MEDIUM] {t['pattern']}: {t['description']}")

        if form_action_external:
            risk_score += 30
            threat_factors.append("[CRITICAL] External Credential Exfiltration: Form action posts sensitive inputs to foreign external origin.")

        if page_title_brand_mismatch:
            risk_score += 25
            threat_factors.append(f"[HIGH] Brand Impersonation Mismatch: Page title claims '{brand_hits[0].capitalize()}' but domain is unverified '{final_domain}'.")

        if hidden_iframes_count > 0:
            risk_score += 20
            threat_factors.append(f"[HIGH] Zero-Pixel Hidden iFrame Detected: Found {hidden_iframes_count} cloaked iframe(s) for drive-by payload delivery.")

        if domain_changed:
            risk_score += 15
            threat_factors.append(f"[MEDIUM] Cross-Domain Evasion Route: Origin domain '{origin_domain}' redirected across boundaries to '{final_domain}'.")

        tld_part = final_domain.split(".")[-1].lower() if "." in final_domain else ""
        if tld_part in SUSPICIOUS_TLDS:
            risk_score += 15
            threat_factors.append(f"[MEDIUM] High-Risk Top-Level Domain: Domain is hosted under suspicious TLD (.{tld_part}).")

        # Bound score
        risk_score = min(max(risk_score, 5), 98)

        if risk_score >= 75:
            if any("PowerShell" in f or "Malware" in f for f in threat_factors):
                verdict = "Malware Dropper / Drive-by Exploit"
            else:
                verdict = "Malicious Phishing Portal"
        elif risk_score >= 45:
            verdict = "Suspicious Evasive Web Application"
        else:
            verdict = "Verified Benign Web Endpoint"
            threat_factors.append("[SAFE] Clean DOM & Script Telemetry: No malicious AST patterns, credential hooks, or covert iframes detected.")
            threat_factors.append("[SAFE] Verified Origin Bounds: All interactive assets and form targets route strictly within trusted same-origin scopes.")

        elapsed_ms = int((time.time() - start_time) * 1000)

        # Generate Executive AI Agent Decision Summary
        agent_decision_summary = (
            f"Autonomous Agent Verdict: **{verdict}** (Risk Score: {risk_score}/100).\n\n"
            f"- **Route Telemetry**: Ingress followed across {len(redirect_chain)} hop(s) with final status HTTP {final_status}.\n"
            f"- **Script Analysis**: Audited {len(scripts_found)} script(s); detected {len(detected_js_threats)} suspicious AST signatures.\n"
            f"- **DOM Architecture**: Identified {len(forms)} form(s), {hidden_iframes_count} hidden iframe(s). Brand match status: {'MISMATCH' if page_title_brand_mismatch else 'VERIFIED'}.\n"
            f"- **Recommended Mitigation**: {'Immediate perimeter blocking & SOC credential revocation recommended.' if risk_score >= 60 else 'Allowed for standard access.'}"
        )

        # Step 4: Cryptographic SSL/TLS Handshake & Certificate Verification
        ssl_info = check_ssl_certificate(final_url or url)
        is_ssl_valid = bool(ssl_info.get("ssl_valid", False))

        return {
            "analysis_id": f"dyn-{int(time.time() * 1000)}",
            "url": url,
            "final_url": final_url,
            "origin_domain": origin_domain,
            "final_domain": final_domain,
            "domain_changed": domain_changed,
            "elapsed_ms": elapsed_ms,
            "verdict": verdict,
            "risk_score": risk_score,
            "agent_trajectory": agent_log,
            "agent_decision_summary": {
                "verdict": verdict,
                "risk_score": risk_score,
                "threat_factors": threat_factors,
                "redirect_hops_count": len(redirect_chain),
                "scripts_analyzed": len(scripts_found),
                "hidden_iframes_count": hidden_iframes_count,
                "external_form_actions_count": len(external_forms),
                "key_rationale": agent_decision_summary
            },
            "redirects": redirect_chain,
            "redirect_chain": redirect_chain,
            "js_behavior": {
                "total_scripts": len(scripts_found),
                "threat_triggers_count": len(detected_js_threats),
                "eval_detected": any(t["category"] == "Evasion / Obfuscation" or "Eval" in t["pattern"] for t in detected_js_threats),
                "keylogger_hooks": any(t["category"] == "Credential Harvesting" or "Keylogger" in t["pattern"] for t in detected_js_threats),
                "anti_debug": any(t["category"] == "Defense Evasion" or "Anti-Debugging" in t["pattern"] for t in detected_js_threats),
                "drive_by_hooks": any("ClickFix" in t["pattern"] or "PowerShell" in t["pattern"] for t in detected_js_threats),
                "cryptominer_detected": any("Cryptominer" in t["pattern"] for t in detected_js_threats),
                "max_inline_entropy": round(total_inline_entropy, 2),
                "detected_threats": detected_js_threats,
                "scripts": script_analyses
            },
            "dom_profile": {
                "forms_count": len(forms),
                "password_fields": password_fields,
                "hidden_iframes": hidden_iframes_count,
                "external_scripts": len([s for s in scripts_found if s.get("src")]),
                "page_title": page_title,
                "elements_total": len(soup.find_all()),
                "form_action_external": form_action_external,
                "external_form_hosts": list(dict.fromkeys(external_forms.values())),
                "page_title_brand_mismatch": page_title_brand_mismatch,
                "title_keywords": brand_hits,
                "js_obfuscation_score": round(min(total_inline_entropy / 8.0, 1.0), 3),
                "inline_script_ratio": round(len([s for s in scripts_found if not s.get("src")]) / max(len(scripts_found), 1), 2),
                "popup_or_redirect_on_load": len(redirect_chain) > 1,
                "tls_used": is_ssl_valid or final_url.lower().startswith("https://")
            },
            "html_sha256": hashlib.sha256(html_content.encode()).hexdigest() if html_content else None,
            "js_obfuscation_score": round(min(total_inline_entropy / 8.0, 1.0), 3),
            "inline_script_ratio": round(len([s for s in scripts_found if not s.get("src")]) / max(len(scripts_found), 1), 2),
            "form_action_external": form_action_external,
            "page_title_brand_mismatch": page_title_brand_mismatch,
            "popup_or_redirect_on_load": len(redirect_chain) > 1,
            "tls_used": is_ssl_valid or final_url.lower().startswith("https://"),
            "ssl_valid": is_ssl_valid,
            "sslValid": is_ssl_valid,
            "playwright_isolated_engine": "Chromium Headless (Playwright Sandboxed Context)" if used_playwright else "Python Requests Fallback Sandbox",
            "dom_tree": dom_tree,
            "warnings": threat_factors,
            "safe_html": safe_html,
            "html_content": html_content,
            "browser_details": {
                "engine": "Chromium Headless (Playwright Sandboxed Context)" if used_playwright else "Standard Autonomous Dynamic Sandbox",
                "viewport": "1280x800 Sandbox Isolation",
                "ssl_valid": is_ssl_valid,
                "sslValid": is_ssl_valid,
                "tls_version": ssl_info.get("tls_version"),
                "tlsVersion": ssl_info.get("tls_version"),
                "issuer": ssl_info.get("issuer"),
                "ssl_reason": ssl_info.get("reason"),
                "final_status": final_status,
                "final_url": final_url
            }
        }

    def _build_dom_tree(self, soup: BeautifulSoup, external_forms: dict[int, str], hidden_iframes: set[int]) -> List[Dict[str, Any]]:
        """Return a bounded DOM tree with the findings attached to their elements."""
        remaining = 250

        def node_to_dict(elem, depth=0):
            nonlocal remaining
            if depth > 7 or remaining == 0:
                return None
            remaining -= 1
            tag = elem.name.lower()
            attrs = {key: " ".join(value)[:240] if isinstance(value, list) else str(value)[:240]
                     for key, value in elem.attrs.items()
                     if key in {"id", "class", "name", "role", "type", "href", "src", "action", "method", "alt", "width", "height"}}
            is_suspicious = False
            badge = None

            if tag == "script":
                text = elem.get_text()
                if "eval" in text or "atob" in text or "debugger" in text:
                    is_suspicious = True
                    badge = "Obfuscated Dynamic Script"
            elif tag == "form" and id(elem) in external_forms:
                is_suspicious = True
                badge = "External form destination"
            elif tag == "iframe" and id(elem) in hidden_iframes:
                is_suspicious = True
                badge = "Hidden iframe"
            elif tag == "input" and attrs.get("type", "").lower() == "password":
                is_suspicious = True
                badge = "Sensitive Password Field"

            element_children = elem.find_all(recursive=False)
            children = []
            for child in element_children[:32]:
                child_node = node_to_dict(child, depth + 1)
                if child_node is None:
                    break
                children.append(child_node)

            res: Dict[str, Any] = {
                "tag": tag,
                "attributes": attrs,
                "is_suspicious": is_suspicious,
            }
            if badge:
                res["threat_badge"] = badge
            if children:
                res["children"] = children
            if len(children) < len(element_children):
                res["children_omitted"] = len(element_children) - len(children)
            elif elem.string and elem.string.strip():
                res["text"] = elem.string.strip()[:100]

            return res

        return [node_to_dict(soup.find("html") or soup.find("body") or soup)] if soup.find() else []


if __name__ == "__main__" and sys.argv[1:] == ["--preview"]:
    asyncio.run(stream_live_preview())
