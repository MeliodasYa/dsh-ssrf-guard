/**
 * SSRF, cloud-metadata & DNS-rebinding outbound request scanner for JS/TS and Python (zero dependencies).
 */
import path from "node:path";

const JS_EXTS = new Set([".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts"]);

export function isEligibleFile(filePath) {
  const norm = String(filePath || "").toLowerCase();
  if (norm.endsWith(".d.ts") || norm.endsWith(".min.js")) return false;
  const ext = path.extname(norm);
  return JS_EXTS.has(ext) || ext === ".py";
}

function codeLines(text, lang) {
  let src = String(text || "");
  if (lang === "js") src = src.replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, " "));
  return src.split(/\r?\n/).map((line) => (lang === "js" ? line.replace(/(^|[^:"'`\\])\/\/.*$/, "$1") : line.replace(/(^|\s)#.*$/, "$1")));
}

const HTTP_SINK_RE = /\b(?:fetch|axios(?:\.(?:get|post|put|patch|delete|request|head))?|https?\.get|got|requests\.(?:get|post|put|patch|delete|request|head)|httpx\.(?:get|post|put|request)|urllib\.request\.urlopen|urlopen)\s*\(/;
const USER_INPUT_RE = /\b(?:req|request|ctx\.request)\.(?:body|query|params|args|form|json|data|values)\b/;
const SAFE_GUARD_RE = /\bsafeFetch\b|\bsafe_urlopen\b|\bREDIRECT_GUARD\b/;

export function scanText(rawText, fileLabel = "src/proxy.ts") {
  const lang = path.extname(String(fileLabel).toLowerCase()) === ".py" ? "py" : "js";
  const rawLines = String(rawText || "").split(/\r?\n/);
  const lines = codeLines(rawText, lang);
  const findings = [];
  const push = (ruleId, severity, i, col, message, fixHint) => {
    findings.push({ ruleId, severity, file: fileLabel, line: i + 1, column: Math.max(1, col + 1), snippet: String(rawLines[i] || "").trim().slice(0, 140), message, fixHint });
  };
  const win = (a, b) => lines.slice(Math.max(0, a), Math.min(lines.length, b)).join("\n");

  for (let i = 0; i < lines.length; i += 1) {
    const code = lines[i];
    if (!code.trim()) continue;

    // 1. USER_URL_OUTBOUND_FETCH
    const sinkM = HTTP_SINK_RE.exec(code);
    if (sinkM && USER_INPUT_RE.test(code) && !SAFE_GUARD_RE.test(code)) {
      push("USER_URL_OUTBOUND_FETCH", "CRITICAL", i, sinkM.index,
        "Request-controlled URL reaches an outbound HTTP client directly, allowing SSRF to `169.254.169.254` or internal localhost/RFC1918 services.",
        "Parse the URL, enforce `https:` and an exact hostname allowlist, resolve DNS and block private/link-local CIDRs, and disable redirects.");
    }

    // 2. SSRF_REDIRECT_BYPASS
    const redirM = /\bredirect\s*:\s*["']follow["']|\ballow_redirects\s*=\s*True|\bfollow_redirects\s*=\s*True\b/.exec(code);
    if (redirM && (HTTP_SINK_RE.test(win(i - 2, i + 2)) || /\bfetch\b|\brequests\b|\bhttpx\b/.test(win(i - 3, i + 3)))) {
      push("SSRF_REDIRECT_BYPASS", "HIGH", i, redirM.index,
        "Following HTTP redirects on outbound user-influenced fetches lets an attacker bounce a valid external URL into `127.0.0.1` or `169.254.169.254`.",
        'Set `redirect: "error"` (Node.js) or `allow_redirects=False` (Python) and re-validate every hop explicitly.');
    }

    // 3. WEAK_URL_HOST_SUBSTRING_CHECK
    const weakM = /\b\w*(?:url|href|endpoint|uri|target)\w*\.(?:includes|indexOf|startsWith|startswith|endsWith|endswith)\s*\(\s*["'][^"']+["']/.exec(code);
    if (weakM && !/\bnew\s+URL\b|\burlparse\b|\.hostname\b/.test(code)) {
      push("WEAK_URL_HOST_SUBSTRING_CHECK", "HIGH", i, weakM.index,
        "Validating URLs with string substring/prefix checks (`.includes()`, `.startsWith()`) is bypassable via query strings, `@` userinfo, or lookalike suffixes.",
        "Parse with `new URL(raw)` / `urllib.parse.urlparse(raw)` and compare `.hostname` against an exact allowlist Set.");
    }

    // 4. DANGEROUS_URL_SCHEME_ALLOWED
    const schemeM = /["'](?:file|gopher|dict|ftp):?["']/.exec(code);
    if (schemeM && !/reject|block|deny|invalid|unsupported/i.test(code)) {
      push("DANGEROUS_URL_SCHEME_ALLOWED", "MEDIUM", i, schemeM.index,
        "Non-HTTP(S) URL schemes (`file:`, `gopher:`, `dict:`, `ftp:`) widen SSRF impact to local file reads or raw TCP smuggling.",
        "Restrict outbound fetches strictly to `https:` (or `http:` only if explicitly needed).");
    }

    // 5. DNS_CHECK_WITHOUT_IP_PINNING
    const dnsM = /\bdns\.(?:promises\.)?lookup\s*\(|\bsocket\.getaddrinfo\s*\(/.exec(code);
    if (dnsM) {
      const look = win(i + 1, i + 12);
      if (HTTP_SINK_RE.test(look) && !/\bdispatcher\b|\bagent\b|\blookup\s*:|\bsafeFetch\b|\bsafe_urlopen\b|\bhttp\.Agent\b|\bpinnedAddr\b/.test(look)) {
        push("DNS_CHECK_WITHOUT_IP_PINNING", "HIGH", i, dnsM.index,
          "Separating DNS resolution from the HTTP fetch (TOCTOU) allows DNS rebinding where a 2nd lookup resolves to an internal IP.",
          "Pin the validated resolved IP on a custom HTTP agent / lookup option so the socket connects to the checked IP only.");
      }
    }
  }

  return findings;
}
