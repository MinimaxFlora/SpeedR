# -*- coding: utf-8 -*-
"""Parse share links / subscriptions / Clash YAML into sing-box outbounds."""

import base64
import json
from urllib.parse import urlparse, parse_qs, unquote

import requests
import yaml


def _first(query, key, default=""):
    values = query.get(key)
    return values[0] if values else default


def _tls(query, server):
    security = _first(query, "security")
    if security not in ("tls", "reality"):
        return None
    tls = {
        "enabled": True,
        "server_name": _first(query, "sni") or _first(query, "peer") or server,
        "insecure": _first(query, "insecure") in ("1", "true")
        or _first(query, "allowInsecure") in ("1", "true"),
    }
    fingerprint = _first(query, "fp")
    if fingerprint:
        tls["utls"] = {"enabled": True, "fingerprint": fingerprint}
    if security == "reality":
        tls["reality"] = {
            "enabled": True,
            "public_key": _first(query, "pbk"),
            "short_id": _first(query, "sid"),
        }
    return tls


def _transport(query):
    network = _first(query, "type", "tcp")
    if network == "ws":
        transport = {"type": "ws", "path": _first(query, "path", "/")}
        host = _first(query, "host")
        if host:
            transport["headers"] = {"Host": host}
        return transport
    if network == "grpc":
        return {"type": "grpc", "service_name": _first(query, "serviceName")}
    if network in ("httpupgrade", "xhttp"):
        transport = {"type": "httpupgrade", "path": _first(query, "path", "/")}
        host = _first(query, "host")
        if host:
            transport["host"] = host
        return transport
    return None


def _node(remarks, server, port, outbound):
    return {
        "group": "N/A",
        "remarks": remarks or server,
        "server": server,
        "server_port": int(port),
        "outbound": outbound,
    }


def parse_link(link):
    """Return a node dict for one share link, or None if unsupported."""
    link = link.strip()
    if link.startswith("vmess://"):
        return _parse_vmess(link)
    if link.startswith("ss://"):
        return _parse_ss(link)
    parsed = urlparse(link)
    scheme = parsed.scheme.lower()
    if scheme not in ("vless", "trojan", "hysteria2", "hy2", "anytls"):
        return None
    server = parsed.hostname or ""
    port = parsed.port or 443
    credential = unquote(parsed.username or "")
    query = parse_qs(parsed.query)
    remarks = unquote(parsed.fragment) if parsed.fragment else server

    if scheme == "vless":
        outbound = {
            "type": "vless", "tag": "proxy", "server": server,
            "server_port": port, "uuid": credential,
        }
        flow = _first(query, "flow")
        if flow:
            outbound["flow"] = flow
        tls = _tls(query, server)
        if tls:
            outbound["tls"] = tls
        transport = _transport(query)
        if transport:
            outbound["transport"] = transport
    elif scheme == "trojan":
        outbound = {
            "type": "trojan", "tag": "proxy", "server": server,
            "server_port": port, "password": credential,
            "tls": {
                "enabled": True,
                "server_name": _first(query, "sni") or _first(query, "peer") or server,
                "insecure": _first(query, "allowInsecure") in ("1", "true"),
            },
        }
        transport = _transport(query)
        if transport:
            outbound["transport"] = transport
    elif scheme in ("hysteria2", "hy2"):
        outbound = {
            "type": "hysteria2", "tag": "proxy", "server": server,
            "server_port": port, "password": credential,
            "tls": {
                "enabled": True,
                "server_name": _first(query, "sni") or server,
                "insecure": _first(query, "insecure") in ("1", "true"),
            },
        }
        pin = _first(query, "pinSHA256")
        if pin:
            outbound["tls"]["certificate_public_key_sha256"] = [pin]
        obfs = _first(query, "obfs")
        if obfs:
            outbound["obfs"] = {"type": obfs, "password": _first(query, "obfs-password")}
        mport = _first(query, "mport")
        if mport:
            outbound["server_ports"] = [mport.replace("-", ":")]
    else:
        outbound = {
            "type": "anytls", "tag": "proxy", "server": server,
            "server_port": port, "password": credential,
            "tls": {
                "enabled": True,
                "server_name": _first(query, "sni") or server,
                "insecure": _first(query, "insecure") in ("1", "true"),
            },
        }
    return _node(remarks, server, port, outbound)


def _b64decode(text):
    text = text.strip().replace("-", "+").replace("_", "/")
    return base64.b64decode(text + "=" * (-len(text) % 4))


def _parse_vmess(link):
    try:
        cfg = json.loads(_b64decode(link[len("vmess://"):]))
    except Exception:
        return None
    server = cfg.get("add", "")
    port = int(cfg.get("port", 443))
    outbound = {
        "type": "vmess", "tag": "proxy", "server": server,
        "server_port": port, "uuid": cfg.get("id", ""),
        "alter_id": int(cfg.get("aid", 0)),
        "security": cfg.get("scy", "auto"),
    }
    if cfg.get("tls") == "tls":
        outbound["tls"] = {
            "enabled": True,
            "server_name": cfg.get("sni") or cfg.get("host") or server,
        }
    network = cfg.get("net", "tcp")
    if network == "ws":
        transport = {"type": "ws", "path": cfg.get("path", "/")}
        if cfg.get("host"):
            transport["headers"] = {"Host": cfg["host"]}
        outbound["transport"] = transport
    elif network == "grpc":
        outbound["transport"] = {"type": "grpc", "service_name": cfg.get("path", "")}
    return _node(cfg.get("ps", ""), server, port, outbound)


def _parse_ss(link):
    body = link[len("ss://"):]
    remarks = ""
    if "#" in body:
        body, remarks = body.split("#", 1)
        remarks = unquote(remarks)
    if "?" in body:
        body = body.split("?", 1)[0]
    try:
        if "@" in body:
            userinfo, hostport = body.rsplit("@", 1)
            try:
                userinfo = _b64decode(userinfo).decode()
            except Exception:
                userinfo = unquote(userinfo)
        else:
            decoded = _b64decode(body).decode()
            userinfo, hostport = decoded.rsplit("@", 1)
        method, password = userinfo.split(":", 1)
        server, port = hostport.rsplit(":", 1)
    except Exception:
        return None
    outbound = {
        "type": "shadowsocks", "tag": "proxy", "server": server,
        "server_port": int(port), "method": method, "password": password,
    }
    return _node(remarks, server, int(port), outbound)


def parse_clash(text):
    try:
        cfg = yaml.safe_load(text)
    except Exception:
        return []
    if not isinstance(cfg, dict):
        return []
    nodes = []
    for proxy in cfg.get("proxies", []) or []:
        node = _clash_proxy(proxy)
        if node:
            nodes.append(node)
    return nodes


def _clash_proxy(proxy):
    kind = str(proxy.get("type", "")).lower()
    server = proxy.get("server", "")
    port = int(proxy.get("port", 443))
    remarks = proxy.get("name", server)
    if kind == "ss":
        outbound = {
            "type": "shadowsocks", "tag": "proxy", "server": server,
            "server_port": port, "method": proxy.get("cipher", ""),
            "password": proxy.get("password", ""),
        }
    elif kind in ("vless", "vmess"):
        outbound = {
            "type": kind, "tag": "proxy", "server": server,
            "server_port": port, "uuid": proxy.get("uuid", ""),
        }
        if kind == "vmess":
            outbound["alter_id"] = int(proxy.get("alterId", 0))
            outbound["security"] = proxy.get("cipher", "auto")
        if proxy.get("flow"):
            outbound["flow"] = proxy["flow"]
        if proxy.get("tls"):
            tls = {
                "enabled": True,
                "server_name": proxy.get("servername") or proxy.get("sni") or server,
                "insecure": bool(proxy.get("skip-cert-verify")),
            }
            reality = proxy.get("reality-opts") or {}
            if reality:
                tls["reality"] = {
                    "enabled": True,
                    "public_key": reality.get("public-key", ""),
                    "short_id": reality.get("short-id", ""),
                }
                if proxy.get("client-fingerprint"):
                    tls["utls"] = {"enabled": True, "fingerprint": proxy["client-fingerprint"]}
            outbound["tls"] = tls
        network = proxy.get("network", "tcp")
        if network == "ws":
            opts = proxy.get("ws-opts") or {}
            transport = {"type": "ws", "path": opts.get("path", "/")}
            host = (opts.get("headers") or {}).get("Host")
            if host:
                transport["headers"] = {"Host": host}
            outbound["transport"] = transport
        elif network == "grpc":
            opts = proxy.get("grpc-opts") or {}
            outbound["transport"] = {"type": "grpc", "service_name": opts.get("grpc-service-name", "")}
    elif kind == "trojan":
        outbound = {
            "type": "trojan", "tag": "proxy", "server": server,
            "server_port": port, "password": proxy.get("password", ""),
            "tls": {
                "enabled": True,
                "server_name": proxy.get("sni") or server,
                "insecure": bool(proxy.get("skip-cert-verify")),
            },
        }
    elif kind in ("hysteria2", "hy2"):
        outbound = {
            "type": "hysteria2", "tag": "proxy", "server": server,
            "server_port": port, "password": proxy.get("password", ""),
            "tls": {
                "enabled": True,
                "server_name": proxy.get("sni") or server,
                "insecure": bool(proxy.get("skip-cert-verify")),
            },
        }
        if proxy.get("obfs"):
            outbound["obfs"] = {"type": proxy["obfs"], "password": proxy.get("obfs-password", "")}
        if proxy.get("ports"):
            outbound["server_ports"] = [str(proxy["ports"]).replace("-", ":")]
    elif kind == "anytls":
        outbound = {
            "type": "anytls", "tag": "proxy", "server": server,
            "server_port": port, "password": proxy.get("password", ""),
            "tls": {
                "enabled": True,
                "server_name": proxy.get("sni") or server,
                "insecure": bool(proxy.get("skip-cert-verify")),
            },
        }
    else:
        return None
    return _node(remarks, server, port, outbound)


SUBSCRIPTION_USER_AGENTS = [
    "v2rayN/7.12.7",
    "NekoBox/1.3.9 (Prefer ClashMeta Format)",
    "sing-box/1.14.10",
    "ClashMetaForAndroid/2.11.14.Meta",
    "Clash",
]


def _is_placeholder(node):
    return node["server_port"] >= 65535 or "不支持" in node["remarks"] or "请更换" in node["remarks"]


def _parse_subscription_text(text):
    nodes = parse_clash(text)
    if nodes:
        return [node for node in nodes if not _is_placeholder(node)]
    try:
        decoded = _b64decode(text).decode("utf-8", "ignore")
    except Exception:
        decoded = text
    nodes = []
    for line in decoded.splitlines():
        node = parse_link(line)
        if node and not _is_placeholder(node):
            nodes.append(node)
    return nodes


def parse_subscription(url):
    """Fetch a subscription (base64 links or Clash YAML) into nodes.

    Airports gate protocols by User-Agent and return placeholder nodes
    to clients they consider unsupported, so try several identities and
    keep the response with the most real nodes.
    """
    single = parse_link(url)
    if single:
        return [single]
    best = []
    last_error = None
    for user_agent in SUBSCRIPTION_USER_AGENTS:
        try:
            response = requests.get(
                url, headers={"User-Agent": user_agent}, timeout=20)
            response.raise_for_status()
        except requests.RequestException as error:
            last_error = error
            continue
        nodes = _parse_subscription_text(response.text.strip())
        if len(nodes) > len(best):
            best = nodes
        if len(best) > 5:
            break
    if not best and last_error:
        raise last_error
    return best
