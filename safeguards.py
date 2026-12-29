"""Local policy checks. OS sandboxing remains mandatory for execution."""
import ast
import ipaddress
import re
import unicodedata


def unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError
    return obj


SENSITIVE = re.compile(
    r"(?i)(?:-----BEGIN [\w ]*PRIVATE KEY|bearer\s+\S+|sk-[\w-]{12,}|gh[pousr]_\w{16,}|"
    r"github_pat_\w+|AKIA[A-Z0-9]{16}|[\w.+-]+@[\w.-]+\.[a-z]{2,}|"
    r"(?:https?|socks[45]?)://[^\s/]+@|[a-z]:[\\/]users[\\/]|/(?:home|users)/|"
    r"(?:api[_-]?key|password|passwd|secret|token|proxy|authorization|access_key)[\"']?\s*[:=])"
)
IP = re.compile(r"(?<!\d)(?:\d{1,3}\.){3}\d{1,3}(?!\d)|(?<![\da-f:])(?:[\da-f]{1,4}:|::)[\da-f:]{1,39}", re.I)
EXAMPLES = tuple(map(ipaddress.ip_network, (
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")))


def mask_addresses(text):
    def replace(match):
        try:
            addr = ipaddress.ip_address(match.group())
        except ValueError:
            return match.group()
        if addr.is_loopback or addr.is_unspecified or any(addr in net for net in EXAMPLES):
            return match.group()
        return "[IP]"
    return IP.sub(replace, text)


def sensitive(text):
    text = unicodedata.normalize("NFKC", text)
    return bool(SENSITIVE.search(text)) or mask_addresses(text) != text


def filter_result(result):
    if "output" in result:
        clean = mask_addresses(result["output"])
        if sensitive(clean):
            return {"ok": False, "error": "sensitive_output"}
        result = {**result, "output": clean}
    return result


FORBIDDEN = set("socket ssl requests urllib http ftplib subprocess ctypes multiprocessing "
                "telnetlib asyncio webbrowser resource winreg".split())
NAMES = set("environ getenv gethostname getaddrinfo gethostbyname getproxies system popen "
            "exec eval compile __import__ fork spawn import_module".split())


def inspect_python(code):
    try:
        tree = ast.parse(code)
    except (SyntaxError, ValueError, RecursionError, OverflowError):
        return "invalid_python"
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            if any(a.name.split(".")[0] in FORBIDDEN for a in node.names):
                return "unsafe_python"
        if isinstance(node, ast.ImportFrom):
            if (node.module or "").split(".")[0] in FORBIDDEN or any(a.name in NAMES for a in node.names):
                return "unsafe_python"
        if isinstance(node, ast.Attribute) and node.attr in NAMES:
            return "unsafe_python"
        if isinstance(node, ast.Name) and node.id in NAMES:
            return "unsafe_python"
    return None


def host_request(reason):
    words = set(re.findall(r"\w+", unicodedata.normalize("NFKC", reason).casefold()))
    target = any(w.startswith(("proxy", "прокси", "vpn", "впн", "интерфейс", "interface",
                               "timezone", "hostname", "адрес", "айпи", "gateway")) for w in words)
    source = any(w.startswith(("host", "system", "computer", "устройств", "пользовател",
                               "компьютер", "local", "настрой", "settings", "моег", "хост")) for w in words)
    return (target and (source or bool(words & {"read", "detect", "my", "мой", "узнать"}))) or (
        "ip" in words and (source or bool(words & {"my", "мой", "external", "public", "внешний"})))
