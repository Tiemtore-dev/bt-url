"""
Protection SSRF : l'analyse d'une URL ne doit jamais atteindre le réseau interne.

- `host_is_public` refuse tout hôte dont une adresse résolue n'est pas globale
  (loopback, privée, link-local, métadonnées cloud 169.254.169.254, etc.).
- `PublicOnlyResolver` rejoue cette vérification au moment de la connexion
  (protection contre le DNS rebinding pour les requêtes aiohttp).
- `follow_redirects` suit une chaîne de redirections en revalidant chaque saut.
"""

import asyncio
import ipaddress
import socket
from urllib.parse import urljoin, urlparse, urlsplit, urlunsplit

import aiohttp
from aiohttp.abc import AbstractResolver

MAX_REDIRECTS = 8
REDIRECT_CODES = (301, 302, 303, 307, 308)


def is_public_ip(ip: str) -> bool:
    try:
        address = ipaddress.ip_address(ip.split("%")[0])
        return address.is_global and not address.is_multicast and not address.is_reserved
    except ValueError:
        return False


def _resolve_sync(hostname: str) -> list[str]:
    infos = socket.getaddrinfo(hostname, None, proto=socket.IPPROTO_TCP)
    return sorted({info[4][0] for info in infos})


def host_is_public_sync(hostname: str) -> bool:
    """Vrai si l'hôte se résout et que TOUTES ses adresses sont publiques."""
    if not hostname:
        return False
    try:
        ipaddress.ip_address(hostname.strip("[]"))
        return is_public_ip(hostname.strip("[]"))
    except ValueError:
        pass
    try:
        addrs = _resolve_sync(hostname)
    except OSError:
        return False
    return bool(addrs) and all(is_public_ip(a) for a in addrs)


def open_public_socket(hostname: str, port: int, timeout: float = 5):
    """Résout une seule fois, refuse tout mélange privé/public et connecte l'IP numérique."""
    infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    if not infos or any(not is_public_ip(info[4][0]) for info in infos):
        raise OSError("Adresse non publique refusée")
    family, kind, proto, _, address = infos[0]
    sock = socket.socket(family, kind, proto)
    try:
        sock.settimeout(timeout)
        sock.connect(address)
        return sock
    except BaseException:
        sock.close()
        raise


async def host_is_public(hostname: str) -> bool:
    return await asyncio.get_running_loop().run_in_executor(None, host_is_public_sync, hostname)


class PublicOnlyResolver(AbstractResolver):
    """Résolveur aiohttp qui refuse les adresses non publiques à la connexion."""

    async def resolve(self, host: str, port: int = 0, family: int = socket.AF_INET):
        loop = asyncio.get_running_loop()
        infos = await loop.getaddrinfo(host, port, family=family, type=socket.SOCK_STREAM)
        out = []
        for fam, _, proto, _, sockaddr in infos:
            ip = sockaddr[0]
            if not is_public_ip(ip):
                raise OSError(f"Adresse non publique refusée : {host} -> {ip}")
            out.append({"hostname": host, "host": ip, "port": port,
                        "family": fam, "proto": proto, "flags": socket.AI_NUMERICHOST})
        return out

    async def close(self) -> None:
        return None


def safe_session(timeout: float = 5) -> aiohttp.ClientSession:
    return aiohttp.ClientSession(
        timeout=aiohttp.ClientTimeout(total=timeout),
        connector=aiohttp.TCPConnector(resolver=PublicOnlyResolver()),
        cookie_jar=aiohttp.DummyCookieJar(),
        auto_decompress=False,
        headers={"Accept-Encoding": "identity", "User-Agent": "bt-url/0.1 (+URL inspection)"},
    )


async def follow_redirects(url: str, max_redirects: int = MAX_REDIRECTS,
                           timeout: float = 5) -> dict:
    """
    Suit les redirections HTTP sans jamais contacter un hôte non public.

    Returns: {"chain": [...], "final_url": str, "blocked": Optional[str], "error": Optional[str]}
    """
    data = await fetch_document(url, max_redirects=max_redirects, timeout=timeout, read_body=False)
    return {k: data[k] for k in ("chain", "final_url", "blocked", "error")}


MAX_BODY_BYTES = 262_144


async def fetch_document(url: str, max_redirects: int = MAX_REDIRECTS, timeout: float = 5,
                         read_body: bool = True, body_types: tuple = ("text/html", "application/xhtml+xml")) -> dict:
    """Une seule page, sans sous-ressource, cookies, authentification ou décompression."""
    from bt_url.lexical import is_valid_url

    out = {"chain": [url], "final_url": url, "blocked": None, "error": None,
           "hops": [], "status": None, "headers": {}, "cookies": [], "body": b"",
           "body_truncated": False, "body_skipped": None}

    async def walk():
        current = url
        async with safe_session(timeout) as session:
            for hop in range(max_redirects + 1):
                if len(current) > 4096 or not is_valid_url(current):
                    out["error"] = "invalid_redirect"
                    break
                host = urlparse(current).hostname or ""
                if not await host_is_public(host):
                    out["blocked"] = current
                    break
                parts = urlsplit(current)
                request_url = urlunsplit(parts._replace(netloc=parts.netloc.rsplit("@", 1)[-1], fragment=""))
                async with session.get(request_url, allow_redirects=False) as response:
                    out["final_url"] = current
                    out["status"] = response.status
                    out["headers"] = {k.lower(): v[:4096] for k, v in response.headers.items()
                                      if k.lower() != "set-cookie"}
                    # Les valeurs de cookies peuvent contenir des sessions : conserver seulement leurs attributs.
                    out["cookies"] = [{"name": name[:100], "secure": bool(cookie["secure"]),
                                       "httponly": bool(cookie["httponly"]), "samesite": cookie["samesite"]}
                                      for name, cookie in list(response.cookies.items())[:50]]
                    out["hops"].append({"url": current, "status": response.status})
                    location = response.headers.get("Location", "")
                    if response.status in REDIRECT_CODES and location:
                        nxt = urljoin(current, location)
                        if nxt in out["chain"]:
                            out["error"] = "redirect_loop"
                            break
                        if hop == max_redirects:
                            out["error"] = "redirect_limit"
                            break
                        out["chain"].append(nxt)
                        current = nxt
                        continue
                    content_type = response.headers.get("Content-Type", "").lower()
                    if read_body and any(kind in content_type for kind in body_types):
                        if response.headers.get("Content-Encoding", "identity").lower() not in ("", "identity"):
                            out["body_skipped"] = "compressed_body"
                            break
                        chunks = bytearray()
                        async for chunk in response.content.iter_chunked(16384):
                            chunks.extend(chunk[:MAX_BODY_BYTES + 1 - len(chunks)])
                            if len(chunks) > MAX_BODY_BYTES:
                                out["body_truncated"] = True
                                break
                        out["body"] = bytes(chunks[:MAX_BODY_BYTES])
                        out["charset"] = response.charset or "utf-8"
                    else:
                        out["body_skipped"] = "not_html" if read_body else "not_requested"
                    break
    try:
        await asyncio.wait_for(walk(), timeout=min(20, timeout * (max_redirects + 1)))
    except (aiohttp.ClientError, asyncio.TimeoutError, OSError, ValueError):
        out["error"] = "request_failed"
    return out
