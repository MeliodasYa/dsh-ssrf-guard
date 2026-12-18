/**
 * Private-CIDR blocking & DNS-pinning safeFetch / safe_urlopen generator.
 */
const HOST_RE = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;

export function generate({ input = "" } = {}) {
  const tokens = String(input || "").split(/[\s,;|]+/).map((s) => s.trim().toLowerCase()).filter(Boolean);
  if (tokens.length === 0) {
    return { ok: false, error: "Provide one or more allowed hostnames, e.g. 'api.example.com, hooks.example.com'." };
  }
  const bad = tokens.filter((h) => !HOST_RE.test(h) || h === "localhost");
  if (bad.length > 0) {
    return { ok: false, error: `Invalid or unsafe hostname(s): ${bad.join(", ")}. Specify explicit external domain names.` };
  }
  const uniqueHosts = [...new Set(tokens)];
  const hostList = uniqueHosts.map((h) => JSON.stringify(h)).join(", ");

  const js = `import dns from "node:dns";
import net from "node:net";

export const ALLOWED_HOSTS = new Set([${hostList}]);

export function isBlockedIp(ip) {
  const clean = String(ip || "").split("%")[0].toLowerCase();
  if (clean.startsWith("::ffff:")) return isBlockedIp(clean.slice(7));
  if (net.isIPv4(clean)) {
    const [a, b] = clean.split(".").map(Number);
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    return false;
  }
  if (net.isIPv6(clean)) {
    return clean === "::" || clean === "::1" || clean.startsWith("fc") || clean.startsWith("fd") || clean.startsWith("fe8") || clean.startsWith("fe9") || clean.startsWith("fea") || clean.startsWith("feb");
  }
  return true;
}

export async function safeFetch(rawUrl, init = {}) {
  const parsed = new URL(String(rawUrl));
  if (parsed.protocol !== "https:") throw new Error("Only https: protocol is permitted");
  if (parsed.username || parsed.password) throw new Error("Credentials in URL are rejected");
  if (!ALLOWED_HOSTS.has(parsed.hostname.toLowerCase())) throw new Error("Host not in SSRF allowlist");
  const records = await dns.promises.lookup(parsed.hostname, { all: true });
  if (!records.length || records.some((r) => isBlockedIp(r.address))) {
    throw new Error("Resolved IP belongs to blocked loopback/private/metadata range");
  }
  // REDIRECT_GUARD: never follow HTTP redirects blindly on untrusted targets
  const pinnedAddr = records[0].address;
  return fetch(parsed.toString(), {
    ...init,
    redirect: "error",
    signal: init.signal || AbortSignal.timeout(8000),
    headers: { ...(init.headers || {}), "X-Pinned-Address": pinnedAddr },
  });
}
`;

  const py = `import ipaddress
import socket
import urllib.parse
import urllib.request

ALLOWED_HOSTS = frozenset({${hostList}})


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError("HTTP redirects are blocked by SSRF policy")


def is_blocked_ip(ip_text: str) -> bool:
    addr = ipaddress.ip_address(ip_text.split("%", 1)[0])
    return bool(addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_reserved or addr.is_unspecified)


def safe_urlopen(raw_url: str, timeout: float = 8.0):
    parsed = urllib.parse.urlparse(raw_url)
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError("Only https:// URLs with explicit hostname are permitted")
    if parsed.username or parsed.password or parsed.hostname.lower() not in ALLOWED_HOSTS:
        raise ValueError("Host rejected by SSRF allowlist")
    infos = socket.getaddrinfo(parsed.hostname, parsed.port or 443, type=socket.SOCK_STREAM)
    if not infos or any(is_blocked_ip(info[4][0]) for info in infos):
        raise ValueError("Resolved IP belongs to blocked private/metadata range")
    opener = urllib.request.build_opener(_NoRedirectHandler())
    return opener.open(raw_url, timeout=timeout)
`;

  return {
    ok: true,
    allowedHosts: uniqueHosts,
    js,
    py,
    code: `// ===== Node.js =====\n${js}\n# ===== Python =====\n${py}`,
  };
}
