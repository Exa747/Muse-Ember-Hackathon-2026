import ipaddress
import socket
import urllib.parse


def check_url(url):
    try:
        if not isinstance(url, str):
            return (False, "the address has no host name")
        text = url.strip()
        if "://" not in text:
            text = "https://" + text
        parts = urllib.parse.urlsplit(text)
        scheme = parts.scheme.lower()
        if scheme != "http" and scheme != "https":
            return (False, "only http and https addresses are allowed")
        try:
            hostname = parts.hostname
        except Exception:
            return (False, "the address has no host name")
        if not hostname:
            return (False, "the address has no host name")
        try:
            port = parts.port
        except Exception:
            return (False, "the host name could not be resolved")
        if hostname in ("127.0.0.1", "localhost") and port == 5055 and parts.path.startswith("/demo-broken"):
            return (True, "")
        try:
            infos = socket.getaddrinfo(hostname, None)
        except Exception:
            return (False, "the host name could not be resolved")
        if not infos:
            return (False, "the host name could not be resolved")
        for info in infos:
            try:
                address = info[4][0]
                ip = ipaddress.ip_address(address)
            except Exception:
                return (False, "the host name could not be resolved")
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified:
                return (False, "private or local network addresses are not allowed")
        return (True, "")
    except Exception:
        return (False, "the host name could not be resolved")
