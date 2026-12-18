import assert from "node:assert/strict";
import test from "node:test";
import { apply as applyPlugin } from "../index.mjs";
import { generate } from "../server/generator.mjs";
import { scanText } from "../server/scanner.mjs";

test("Catches all 5 SSRF & DNS rebinding hazards in JS/TS and Python", () => {
  const js = `
const SCHEMES = ["http", "file", "gopher"];
app.get("/proxy", async (req, res) => {
  const target = req.query.webhook;
  if (!target.includes("api.example.com")) return res.status(400).end();
  await dns.promises.lookup(new URL(target).hostname);
  const r = await fetch(target, { redirect: "follow" });
  const r2 = await fetch(req.body.url);
  res.send(await r.text());
});
`;
  const jsRules = new Set(scanText(js, "src/proxy.ts").map((f) => f.ruleId));
  for (const r of [
    "USER_URL_OUTBOUND_FETCH",
    "SSRF_REDIRECT_BYPASS",
    "WEAK_URL_HOST_SUBSTRING_CHECK",
    "DANGEROUS_URL_SCHEME_ALLOWED",
    "DNS_CHECK_WITHOUT_IP_PINNING",
  ]) {
    assert.ok(jsRules.has(r), r);
  }

  const py = `
def webhook(request):
    return requests.get(request.args["url"], allow_redirects=True)
`;
  const pyRules = new Set(scanText(py, "app/webhook.py").map((f) => f.ruleId));
  assert.ok(pyRules.has("USER_URL_OUTBOUND_FETCH"));
  assert.ok(pyRules.has("SSRF_REDIRECT_BYPASS"));
});

test("safeFetch generator blocks metadata/private CIDRs at runtime and passes self-audit", async () => {
  assert.equal(generate({ input: "localhost" }).ok, false);
  const res = generate({ input: "api.example.com, hooks.example.com" });
  assert.equal(res.ok, true);
  assert.equal(scanText(res.js, "safe-fetch.mjs").length, 0);
  assert.equal(scanText(res.py, "safe_urlopen.py").length, 0);

  const mod = await import("data:text/javascript," + encodeURIComponent(res.js));
  assert.equal(mod.isBlockedIp("169.254.169.254"), true);
  assert.equal(mod.isBlockedIp("127.0.0.1"), true);
  assert.equal(mod.isBlockedIp("10.1.2.3"), true);
  assert.equal(mod.isBlockedIp("172.16.0.5"), true);
  assert.equal(mod.isBlockedIp("192.168.1.1"), true);
  assert.equal(mod.isBlockedIp("::1"), true);
  assert.equal(mod.isBlockedIp("fe80::1"), true);
  assert.equal(mod.isBlockedIp("93.184.216.34"), false);
});

test("Cordis plugin registration enforces ownerAdmission 403/200", async () => {
  const routes = []; const tools = [];
  applyPlugin({
    inject(deps, fn) {
      if (deps.includes("tools")) fn({ tools: { register: (t) => tools.push(t) } });
      if (deps.includes("webServer")) fn({ connection: { admit: () => ({ peer: { principal: { kind: "owner" } } }) }, webServer: { register: (r) => routes.push(r) } });
    },
  });
  assert.equal(tools.length, 2);
  let status = 0;
  const res = { headersSent: false, writeHead(s) { status = s; }, end() {} };
  await routes[0].handler({ url: "/dsh-ssrf-guard/api/state", method: "GET" }, res, { principal: { kind: "guest" } });
  assert.equal(status, 403);
  await routes[0].handler({ url: "/dsh-ssrf-guard/api/state", method: "GET" }, res, { principal: { kind: "owner" } });
  assert.equal(status, 200);
});
