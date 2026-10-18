"""Port/service classification shared by the Nmap and live collectors."""

from __future__ import annotations

from aienum.models import Category

# Port -> (service label, category, tags). Anything not listed is a generic open port.
SERVICE_TABLE: dict[int, tuple[str, Category, list[str]]] = {
    21: ("ftp", Category.CLEARTEXT_PROTOCOL, ["cleartext", "file-transfer"]),
    22: ("ssh", Category.REMOTE_ACCESS, ["remote-access", "encrypted"]),
    23: ("telnet", Category.CLEARTEXT_PROTOCOL, ["cleartext", "remote-access", "legacy"]),
    25: ("smtp", Category.OPEN_PORT, ["mail"]),
    53: ("dns", Category.OPEN_PORT, ["dns"]),
    80: ("http", Category.OPEN_PORT, ["web"]),
    110: ("pop3", Category.CLEARTEXT_PROTOCOL, ["cleartext", "mail"]),
    111: ("rpcbind", Category.FILE_SHARING, ["rpc", "nfs"]),
    135: ("msrpc", Category.FILE_SHARING, ["windows", "rpc"]),
    139: ("netbios-ssn", Category.FILE_SHARING, ["windows", "smb"]),
    143: ("imap", Category.CLEARTEXT_PROTOCOL, ["cleartext", "mail"]),
    389: ("ldap", Category.INFO_DISCLOSURE, ["directory", "cleartext"]),
    443: ("https", Category.OPEN_PORT, ["web", "encrypted"]),
    445: ("microsoft-ds", Category.FILE_SHARING, ["windows", "smb"]),
    512: ("exec", Category.CLEARTEXT_PROTOCOL, ["legacy", "remote-access"]),
    513: ("login", Category.CLEARTEXT_PROTOCOL, ["legacy", "remote-access"]),
    514: ("shell", Category.CLEARTEXT_PROTOCOL, ["legacy", "remote-access"]),
    1433: ("ms-sql-s", Category.DATABASE_EXPOSED, ["database", "windows"]),
    1521: ("oracle", Category.DATABASE_EXPOSED, ["database"]),
    2049: ("nfs", Category.FILE_SHARING, ["nfs"]),
    2375: ("docker", Category.ADMIN_PANEL, ["container", "api", "unauthenticated"]),
    3306: ("mysql", Category.DATABASE_EXPOSED, ["database"]),
    3389: ("ms-wbt-server", Category.REMOTE_ACCESS, ["remote-access", "windows", "rdp"]),
    5432: ("postgresql", Category.DATABASE_EXPOSED, ["database"]),
    5900: ("vnc", Category.REMOTE_ACCESS, ["remote-access", "vnc"]),
    5985: ("wsman", Category.REMOTE_ACCESS, ["remote-access", "windows", "winrm"]),
    6379: ("redis", Category.DATABASE_EXPOSED, ["database", "unauthenticated"]),
    8080: ("http-proxy", Category.OPEN_PORT, ["web"]),
    8443: ("https-alt", Category.OPEN_PORT, ["web", "encrypted"]),
    9200: ("elasticsearch", Category.DATABASE_EXPOSED, ["database", "api"]),
    11211: ("memcached", Category.DATABASE_EXPOSED, ["cache", "unauthenticated"]),
    27017: ("mongodb", Category.DATABASE_EXPOSED, ["database"]),
}

# Service names (as Nmap reports them) that imply a category regardless of port.
SERVICE_NAME_CATEGORY: dict[str, tuple[Category, list[str]]] = {
    "ssh": (Category.REMOTE_ACCESS, ["remote-access"]),
    "telnet": (Category.CLEARTEXT_PROTOCOL, ["cleartext", "remote-access", "legacy"]),
    "ftp": (Category.CLEARTEXT_PROTOCOL, ["cleartext", "file-transfer"]),
    "ms-wbt-server": (Category.REMOTE_ACCESS, ["remote-access", "rdp", "windows"]),
    "rdp": (Category.REMOTE_ACCESS, ["remote-access", "rdp", "windows"]),
    "vnc": (Category.REMOTE_ACCESS, ["remote-access", "vnc"]),
    "microsoft-ds": (Category.FILE_SHARING, ["smb", "windows"]),
    "netbios-ssn": (Category.FILE_SHARING, ["smb", "windows"]),
    "smb": (Category.FILE_SHARING, ["smb", "windows"]),
    "mysql": (Category.DATABASE_EXPOSED, ["database"]),
    "postgresql": (Category.DATABASE_EXPOSED, ["database"]),
    "ms-sql-s": (Category.DATABASE_EXPOSED, ["database"]),
    "mongodb": (Category.DATABASE_EXPOSED, ["database"]),
    "redis": (Category.DATABASE_EXPOSED, ["database", "unauthenticated"]),
    "memcached": (Category.DATABASE_EXPOSED, ["cache", "unauthenticated"]),
    "elasticsearch": (Category.DATABASE_EXPOSED, ["database", "api"]),
    "docker": (Category.ADMIN_PANEL, ["container", "api"]),
}


def classify(port: int, service_name: str | None) -> tuple[str, Category, list[str]]:
    """Return ``(service, category, tags)`` for a port and optional Nmap service name."""
    name = (service_name or "").lower().strip()
    if name in SERVICE_NAME_CATEGORY:
        category, tags = SERVICE_NAME_CATEGORY[name]
        return name, category, list(tags)
    if port in SERVICE_TABLE:
        svc, category, tags = SERVICE_TABLE[port]
        return (name or svc), category, list(tags)
    return (name or "unknown"), Category.OPEN_PORT, []
