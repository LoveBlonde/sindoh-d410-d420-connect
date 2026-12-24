"""
Local XSLT-to-HTML Reverse Proxy for Konica Minolta / Sindoh MFP Web Connection (/wcd/).
Modern Chrome & Edge removed native client-side XSLT rendering, causing MFP admin pages
(`*.xml` with `<?xml-stylesheet href="*.xsl"?>`) to render blank.
This lightweight localhost-only reverse proxy fetches XML + XSL from the MFP on LAN,
renders XSLT 1.0 server-side using `lxml` (libxslt), preserves cookies/sessions/forms/POSTs,
and serves clean UTF-8 HTML to the system's default web browser — without modifying browser policies!
"""

from __future__ import annotations

import http.server
import json
import re
import socketserver
import ssl
import threading
import urllib.error
import urllib.parse
import urllib.request
from typing import Dict, Optional, Tuple

from core.ftp_scan_server import _get_appdata_dir

try:
    from lxml import etree as _etree
except Exception:
    _etree = None


_PI_STYLESHEET_RE = re.compile(
    r"<\?xml-stylesheet\b[^>]*\bhref\s*=\s*['\"]([^'\"]+)['\"][^>]*\?>",
    re.IGNORECASE,
)


def save_last_mfp_info(mfp_ip: str, model: str = "", web_scheme: str = "http") -> None:
    """Persist the last configured MFP IP/model so the Admin Viewer pre-fills it automatically."""
    ip = (mfp_ip or "").strip()
    if not ip:
        return
    try:
        path = _get_appdata_dir() / "last_mfp.json"
        data = {
            "mfp_ip": ip,
            "model": (model or "").strip(),
            "web_scheme": (web_scheme or "http").strip().lower(),
        }
        path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    except Exception:
        pass


def load_last_mfp_info() -> Tuple[str, str, str]:
    """Return `(mfp_ip, model, web_scheme)` from `last_mfp.json` (falling back to `scan_profile.json`)."""
    app_dir = _get_appdata_dir()
    for fname in ("last_mfp.json", "scan_profile.json"):
        p = app_dir / fname
        if p.is_file():
            try:
                data = json.loads(p.read_text(encoding="utf-8"))
                ip = str(data.get("mfp_ip") or "").strip()
                if ip:
                    model = str(data.get("model") or "").strip()
                    scheme = str(data.get("web_scheme") or "http").strip().lower()
                    return ip, model, scheme if scheme in ("http", "https") else "http"
            except Exception:
                continue
    return "", "", "http"


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _build_lan_opener() -> urllib.request.OpenerDirector:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=ctx),
        _NoRedirectHandler(),
    )


def _strip_cookie_domain_and_secure(cookie_hdr: str) -> str:
    """Adjust Set-Cookie header so localhost HTTP accepts cookies issued by the MFP."""
    parts = []
    for seg in cookie_hdr.split(";"):
        low = seg.strip().lower()
        if low.startswith("domain=") or low == "secure" or low.startswith("samesite=none"):
            continue
        parts.append(seg.strip())
    return "; ".join(parts)


if _etree is not None:

    class _MfpResourceResolver(_etree.Resolver):
        """Resolve relative `<xsl:include>`, `<xsl:import>`, and `document()` calls against the MFP."""

        def __init__(self, fetch_fn, base_url: str) -> None:
            super().__init__()
            self._fetch_fn = fetch_fn
            self._base_url = base_url

        def resolve(self, url, pubid, context):
            if not url:
                return None
            target = urllib.parse.urljoin(self._base_url, url)
            raw = self._fetch_fn(target)
            if raw is not None:
                return self.resolve_string(raw, context, base_url=target)
            return None


class _ThreadingProxyHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, server_address, handler_cls, target_ip: str, scheme: str = "http") -> None:
        super().__init__(server_address, handler_cls)
        self.target_ip = target_ip
        self.scheme = scheme
        self.opener = _build_lan_opener()
        self.resource_cache: Dict[str, bytes] = {}
        self.cache_lock = threading.Lock()

    def set_target(self, target_ip: str, scheme: str = "http") -> None:
        clean_ip = target_ip.strip()
        if clean_ip.startswith("https://"):
            scheme = "https"
            clean_ip = clean_ip[len("https://") :].split("/", 1)[0]
        elif clean_ip.startswith("http://"):
            scheme = "http"
            clean_ip = clean_ip[len("http://") :].split("/", 1)[0]
        else:
            clean_ip = clean_ip.split("/", 1)[0]
        self.target_ip = clean_ip
        self.scheme = scheme
        with self.cache_lock:
            self.resource_cache.clear()

    def fetch_cached_resource(self, full_url: str, cookie: str = "", accept_lang: str = "") -> Optional[bytes]:
        cache_key = f"{full_url}|{accept_lang}"
        with self.cache_lock:
            if cache_key in self.resource_cache:
                return self.resource_cache[cache_key]
        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
            "Accept-Language": accept_lang or "ko,en-US;q=0.7,en;q=0.3",
        }
        if cookie:
            headers["Cookie"] = cookie
        try:
            req = urllib.request.Request(full_url, headers=headers)
            with self.opener.open(req, timeout=8.0) as resp:
                raw = resp.read()
            if raw:
                with self.cache_lock:
                    if len(self.resource_cache) > 256:
                        self.resource_cache.clear()
                    self.resource_cache[cache_key] = raw
                return raw
        except Exception:
            return None
        return None


def transform_xml_with_xslt(
    xml_bytes: bytes,
    request_url: str,
    fetch_resource_fn,
) -> Optional[bytes]:
    """
    If `xml_bytes` references an XSLT stylesheet (`<?xml-stylesheet href="..."?>`),
    fetch the XSL (and any includes) via `fetch_resource_fn` and transform to UTF-8 HTML.
    Returns `None` if no stylesheet is referenced or if transformation cannot be performed.
    """
    if _etree is None or not xml_bytes:
        return None

    head_text = xml_bytes[:4096].decode("utf-8", errors="ignore").lstrip("\ufeff \t\r\n")
    m = _PI_STYLESHEET_RE.search(head_text)
    if not m:
        return None

    xsl_href = m.group(1).strip()
    if not xsl_href:
        return None

    xsl_url = urllib.parse.urljoin(request_url, xsl_href)
    xsl_bytes = fetch_resource_fn(xsl_url)
    if not xsl_bytes:
        return None

    try:
        xml_parser = _etree.XMLParser(recover=True, resolve_entities=False, no_network=True)
        xml_parser.resolvers.add(_MfpResourceResolver(fetch_resource_fn, request_url))
        xml_doc = _etree.fromstring(xml_bytes, parser=xml_parser)

        xsl_parser = _etree.XMLParser(recover=True, resolve_entities=False, no_network=True)
        xsl_parser.resolvers.add(_MfpResourceResolver(fetch_resource_fn, xsl_url))
        xsl_doc = _etree.fromstring(xsl_bytes, parser=xsl_parser)

        transform = _etree.XSLT(xsl_doc)
        result_tree = transform(xml_doc)
        html_bytes = bytes(result_tree)
        if not html_bytes:
            html_bytes = str(result_tree).encode("utf-8", errors="ignore")
        return html_bytes if html_bytes else None
    except Exception:
        return None


class _WcdProxyRequestHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args) -> None:
        pass

    def _proxy_request(self, method: str) -> None:
        srv: _ThreadingProxyHTTPServer = self.server  # type: ignore[assignment]
        target_ip = srv.target_ip
        if not target_ip:
            msg = b"<html><body><h3>No MFP IP configured.</h3></body></html>"
            self.send_response(400)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(msg)))
            self.end_headers()
            self.wfile.write(msg)
            return

        body = b""
        content_len = int(self.headers.get("Content-Length") or "0")
        if content_len > 0:
            body = self.rfile.read(content_len)

        cookie = self.headers.get("Cookie", "")
        accept_lang = self.headers.get("Accept-Language", "ko,en-US;q=0.7,en;q=0.3")
        proxy_host = f"127.0.0.1:{srv.server_address[1]}"

        fwd_headers = {
            "User-Agent": self.headers.get("User-Agent", "Mozilla/5.0"),
            "Accept": self.headers.get("Accept", "*/*"),
            "Accept-Language": accept_lang,
        }
        if cookie:
            fwd_headers["Cookie"] = cookie
        if self.headers.get("Content-Type"):
            fwd_headers["Content-Type"] = self.headers["Content-Type"]
        if self.headers.get("Referer"):
            ref = self.headers["Referer"].replace(f"http://{proxy_host}", f"{srv.scheme}://{target_ip}")
            fwd_headers["Referer"] = ref
        if self.headers.get("Origin"):
            orig = self.headers["Origin"].replace(f"http://{proxy_host}", f"{srv.scheme}://{target_ip}")
            fwd_headers["Origin"] = orig

        upstream_url = f"{srv.scheme}://{target_ip}{self.path}"
        req = urllib.request.Request(
            upstream_url,
            data=body if method == "POST" else None,
            headers=fwd_headers,
            method=method,
        )

        status_code = 200
        resp_headers = []
        resp_body = b""
        content_type = "application/octet-stream"

        try:
            with srv.opener.open(req, timeout=12.0) as resp:
                status_code = resp.status
                resp_headers = list(resp.headers.items())
                content_type = resp.headers.get("Content-Type", content_type)
                resp_body = resp.read()
        except urllib.error.HTTPError as e:
            status_code = e.code
            resp_headers = list(e.headers.items()) if e.headers else []
            content_type = e.headers.get("Content-Type", content_type) if e.headers else content_type
            try:
                resp_body = e.read()
            except Exception:
                resp_body = b""
        except Exception as e:
            # If HTTP failed on port 80, try HTTPS fallback once automatically
            if srv.scheme == "http":
                try:
                    https_url = f"https://{target_ip}{self.path}"
                    req2 = urllib.request.Request(
                        https_url,
                        data=body if method == "POST" else None,
                        headers=fwd_headers,
                        method=method,
                    )
                    with srv.opener.open(req2, timeout=10.0) as resp2:
                        srv.scheme = "https"
                        upstream_url = https_url
                        status_code = resp2.status
                        resp_headers = list(resp2.headers.items())
                        content_type = resp2.headers.get("Content-Type", content_type)
                        resp_body = resp2.read()
                except Exception:
                    err_html = (
                        f"<html><meta charset='utf-8'><body style='font-family:Malgun Gothic,sans-serif;padding:30px'>"
                        f"<h2>복합기({target_ip})에 연결할 수 없습니다</h2>"
                        f"<p>오류: {e}</p>"
                        f"<p>복합기 전원과 IP 주소, 같은 네트워크 연결 여부를 확인해 주세요.</p>"
                        f"</body></html>"
                    ).encode("utf-8")
                    self.send_response(502)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(err_html)))
                    self.end_headers()
                    self.wfile.write(err_html)
                    return
            else:
                err_html = (
                    f"<html><meta charset='utf-8'><body style='font-family:Malgun Gothic,sans-serif;padding:30px'>"
                    f"<h2>복합기({target_ip})에 연결할 수 없습니다</h2>"
                    f"<p>오류: {e}</p>"
                    f"</body></html>"
                ).encode("utf-8")
                self.send_response(502)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(err_html)))
                self.end_headers()
                self.wfile.write(err_html)
                return

        # Transform XML+XSLT responses to HTML server-side
        transformed = False
        is_xml = "xml" in content_type.lower() or resp_body[:64].lstrip().startswith(b"<?xml")
        if is_xml and resp_body and status_code == 200:
            def _fetch(url: str) -> Optional[bytes]:
                return srv.fetch_cached_resource(url, cookie=cookie, accept_lang=accept_lang)

            html_out = transform_xml_with_xslt(resp_body, upstream_url, _fetch)
            if html_out is not None:
                resp_body = html_out
                content_type = "text/html; charset=utf-8"
                transformed = True

        # Rewrite hardcoded MFP origin in HTML/JS responses so links stay inside localhost proxy
        if ("html" in content_type.lower() or "javascript" in content_type.lower()) and resp_body:
            for orig_prefix in (f"http://{target_ip}", f"https://{target_ip}"):
                b_pref = orig_prefix.encode("ascii", errors="ignore")
                if b_pref in resp_body:
                    resp_body = resp_body.replace(b_pref, f"http://{proxy_host}".encode("ascii"))

        self.send_response(status_code)
        for k, v in resp_headers:
            kl = k.lower()
            if kl in ("transfer-encoding", "content-length", "connection", "keep-alive", "content-encoding"):
                continue
            if kl == "content-type" and transformed:
                continue
            if kl == "location":
                loc = v
                for orig_prefix in (f"http://{target_ip}", f"https://{target_ip}"):
                    if loc.lower().startswith(orig_prefix.lower()):
                        loc = f"http://{proxy_host}" + loc[len(orig_prefix) :]
                        break
                self.send_header("Location", loc)
                continue
            if kl == "set-cookie":
                self.send_header("Set-Cookie", _strip_cookie_domain_and_secure(v))
                continue
            self.send_header(k, v)

        if transformed:
            self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(resp_body)))
        self.send_header("Connection", "close")
        self.end_headers()
        if method != "HEAD":
            self.wfile.write(resp_body)

    def do_GET(self) -> None:
        self._proxy_request("GET")

    def do_POST(self) -> None:
        self._proxy_request("POST")

    def do_HEAD(self) -> None:
        self._proxy_request("HEAD")

    def do_OPTIONS(self) -> None:
        self._proxy_request("OPTIONS")


class WcdXsltProxyServer:
    """Manages a background localhost XSLT reverse proxy server pointing at a Konica Minolta / Sindoh MFP."""

    def __init__(self, target_ip: str = "", scheme: str = "http") -> None:
        self.target_ip = target_ip.strip()
        self.scheme = scheme
        self._httpd: Optional[_ThreadingProxyHTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self.port: int = 0

    def start(self, target_ip: Optional[str] = None, scheme: str = "http") -> str:
        if target_ip is not None:
            self.target_ip = target_ip.strip()
            self.scheme = scheme
        if self._httpd is None:
            self._httpd = _ThreadingProxyHTTPServer(
                ("127.0.0.1", 0),
                _WcdProxyRequestHandler,
                target_ip=self.target_ip,
                scheme=self.scheme,
            )
            self.port = int(self._httpd.server_address[1])
            self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
            self._thread.start()
        else:
            self._httpd.set_target(self.target_ip, self.scheme)
        return f"http://127.0.0.1:{self.port}/"

    def stop(self) -> None:
        if self._httpd is not None:
            try:
                self._httpd.shutdown()
                self._httpd.server_close()
            except Exception:
                pass
            self._httpd = None
            self.port = 0
