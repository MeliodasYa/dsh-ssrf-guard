/**
 * dsh-ssrf-guard — Browser UI (Apple HIG SSRF Guard Workbench, zero external deps).
 */
window.__ModuleLoader__.load({
  id: "dsh-ssrf-guard",
  factory: (require) => {
    const React = require("react");
    const { useState, useEffect, useCallback } = React;
    const h = React.createElement;

    const PANEL_ID = "dsh-ssrf-guard-panel";
    const SIDE_ID = "dsh-ssrf-guard-side";
    const API_BASE = "/dsh-ssrf-guard/api";
    const STYLE_ID = "dsh-ssrf-guard-style";

    const I18N = {
      "en": {
        "filesScanned": "Files",
        "critical": "Critical",
        "liveAlerts": "Live Alerts",
        "scanning": "Auditing...",
        "title": "SSRF Guard",
        "subtitle": "User URL → Outbound HTTP · Redirect Bypass · Weak Host Check · Scheme · DNS Rebinding",
        "auditTab": "SSRF Sinks",
        "guardTab": "safeFetch Gen",
        "hits": "SSRF Sinks",
        "scanBtn": "Audit Outbound URLs",
        "genBtn": "Generate safeFetch",
        "noScan": "Click Audit Outbound URLs to catch server-side fetches attackers can aim at 169.254.169.254 or localhost.",
        "cleanMsg": "No unvalidated outbound URL fetches, redirect bypasses, or DNS rebinding gaps detected."
      },
      "zh": {
        "filesScanned": "已扫文件",
        "critical": "高危",
        "liveAlerts": "写入告警",
        "scanning": "正在审计...",
        "title": "SSRF Guard 服务端请求伪造盾",
        "subtitle": "用户 URL 直连外网 · 重定向绕过 · 弱域名校验 · 危险协议 · DNS 重绑定",
        "auditTab": "SSRF 入口",
        "guardTab": "安全请求生成",
        "hits": "SSRF 入口",
        "scanBtn": "审计外联请求",
        "genBtn": "生成 safeFetch",
        "noScan": "点击「审计外联请求」，揪出会被攻击者指向内网接口或云元数据服务的服务端抓取调用。",
        "cleanMsg": "未发现未经隔离的用户外联 URL、重定向绕过或 DNS 重绑定隐患！"
      }
    };

    const CSS = `
.sg-root { --sg-bg:#f5f5f7; --sg-surface:#ffffff; --sg-glass:rgba(255,255,255,0.78); --sg-fill:rgba(118,118,128,0.12); --sg-border:rgba(60,60,67,0.12); --sg-text:#1d1d1f; --sg-text-2:rgba(29,29,31,0.68); --sg-blue:#0071e3; --sg-green:#248a3d; --sg-red:#d70015; --sg-red-tint:rgba(255,59,48,0.14); --sg-font:-apple-system,BlinkMacSystemFont,"SF Pro Display","SF Pro Text","PingFang SC",sans-serif; --sg-mono:ui-monospace,"SF Mono",Menlo,Consolas,monospace; font-family:var(--sg-font); color:var(--sg-text); background:var(--sg-bg); height:100%; display:flex; flex-direction:column; overflow:hidden; -webkit-font-smoothing:antialiased; }
html.dark .sg-root,[data-theme="dark"] .sg-root,[data-color-mode="dark"] .sg-root { --sg-bg:#000000; --sg-surface:#1c1c1e; --sg-glass:rgba(28,28,30,0.78); --sg-fill:rgba(118,118,128,0.24); --sg-border:rgba(255,255,255,0.12); --sg-text:#f5f5f7; --sg-text-2:rgba(245,245,247,0.70); --sg-blue:#0a84ff; --sg-green:#30d158; --sg-red:#ff453a; --sg-red-tint:rgba(255,69,58,0.18); }
@media (prefers-color-scheme:dark) { .sg-root { --sg-bg:#000000; --sg-surface:#1c1c1e; --sg-glass:rgba(28,28,30,0.78); --sg-fill:rgba(118,118,128,0.24); --sg-border:rgba(255,255,255,0.12); --sg-text:#f5f5f7; --sg-text-2:rgba(245,245,247,0.70); --sg-blue:#0a84ff; --sg-green:#30d158; --sg-red:#ff453a; --sg-red-tint:rgba(255,69,58,0.18); } }
.sg-num { font-variant-numeric:tabular-nums; }
.sg-bar { display:flex; align-items:center; justify-content:space-between; gap:10px; padding:12px 16px; background:var(--sg-glass); backdrop-filter:blur(20px) saturate(180%); border-bottom:1px solid var(--sg-border); flex-wrap:wrap; }
.sg-seg { display:inline-flex; padding:2px; gap:2px; background:var(--sg-fill); border-radius:10px; }
.sg-seg button { border:0; background:transparent; color:var(--sg-text-2); font-size:12px; font-weight:500; padding:4px 10px; border-radius:8px; cursor:pointer; }
.sg-seg button[aria-selected="true"] { background:var(--sg-surface); color:var(--sg-text); box-shadow:0 1px 3px rgba(0,0,0,0.12); }
.sg-btn { border:0; border-radius:9999px; font-size:12px; font-weight:500; padding:6px 13px; cursor:pointer; background:var(--sg-fill); color:var(--sg-text); }
.sg-btn-primary { background:var(--sg-blue); color:#fff; }
.sg-body { flex:1; overflow-y:auto; padding:14px 16px; display:flex; flex-direction:column; gap:12px; }
.sg-bento { display:grid; grid-template-columns:repeat(auto-fit,minmax(135px,1fr)); gap:10px; }
.sg-card { background:var(--sg-surface); border:1px solid var(--sg-border); border-radius:14px; padding:13px 15px; }
.sg-kpi-label { font-size:11px; color:var(--sg-text-2); font-weight:500; }
.sg-kpi-val { font-size:21px; font-weight:600; letter-spacing:-0.025em; margin-top:3px; }
.sg-pill { display:inline-flex; align-items:center; gap:6px; padding:3px 9px; border-radius:9999px; font-size:11px; font-weight:600; border:1px solid var(--sg-border); background:var(--sg-fill); cursor:pointer; }
.sg-badge { display:inline-flex; align-items:center; padding:2px 8px; border-radius:9999px; font-size:11px; font-weight:600; }
.sg-area { width:100%; min-height:110px; box-sizing:border-box; background:var(--sg-fill); border:1px solid transparent; border-radius:10px; padding:9px 11px; color:var(--sg-text); font-family:var(--sg-mono); font-size:12px; outline:none; resize:vertical; }
`;

    function ensureStyle() { if (typeof document !== "undefined" && !document.getElementById(STYLE_ID)) { const el = document.createElement("style"); el.id = STYLE_ID; el.textContent = CSS; document.head.appendChild(el); } }
    function GlyphIcon({ size = 18 }) {
      return h("svg", { width: size, height: size, viewBox: "0 0 24 24", fill: "none", stroke: "currentColor", strokeWidth: 1.75, strokeLinecap: "round", strokeLinejoin: "round" },
        h("path", { d: "M12 3L20 6L20 12L12 21L4 12L4 6L12 3M9 12L15 12M12 9L15 12L12 15" })
      );
    }
    async function apiFetch(route, opts = {}) { const res = await fetch(`${API_BASE}${route}`, { headers: { "Content-Type": "application/json", ...(opts.headers || {}) }, ...opts }); return res.json(); }
    class ErrorBoundary extends React.Component {
      constructor(props) { super(props); this.state = { error: null }; }
      static getDerivedStateFromError(error) { return { error }; }
      render() { return this.state.error ? h("div", { className: "sg-root", style: { padding: 16 } }, String(this.state.error.message || this.state.error)) : this.props.children; }
    }

    function MainPanel({ defaultLang = "zh" }) {
      const [lang, setLang] = useState(defaultLang);
      const t = I18N[lang] || I18N.en;
      const [tab, setTab] = useState("audit");
      const [state, setState] = useState(null);
      const [scan, setScan] = useState(null);
      const [ifaceIn, setIfaceIn] = useState("api.example.com, hooks.example.com");
      const [gRes, setGRes] = useState(null);
      const [busy, setBusy] = useState(false);

      useEffect(() => { ensureStyle(); }, []);
      const refresh = useCallback(async () => { try { const r = await apiFetch("/state"); if (r?.ok) { setState(r); if (r.lastScan) setScan(r.lastScan); } } catch {} }, []);
      useEffect(() => { refresh(); }, [refresh]);

      async function runScan() { setBusy(true); try { const r = await apiFetch("/scan", { method: "POST", body: JSON.stringify({}) }); if (r?.ok) setScan(r); } finally { setBusy(false); } }
      async function genGuard() { setBusy(true); try { setGRes(await apiFetch("/generate", { method: "POST", body: JSON.stringify({ input: ifaceIn }) })); } finally { setBusy(false); } }

      return h("div", { className: "sg-root" },
        h("div", { className: "sg-bar" },
          h("div", { style: { display: "flex", alignItems: "center", gap: 10 } }, h(GlyphIcon, { size: 19 }),
            h("div", null, h("div", { style: { fontSize: 14, fontWeight: 600, letterSpacing: "-0.02em" } }, t.title), h("div", { style: { fontSize: 11, color: "var(--sg-text-2)" } }, t.subtitle))
          ),
          h("div", { style: { display: "flex", alignItems: "center", gap: 8 } },
            h("div", { className: "sg-seg" },
              h("button", { "aria-selected": tab === "audit", onClick: () => setTab("audit") }, t.auditTab),
              h("button", { "aria-selected": tab === "guard", onClick: () => setTab("guard") }, t.guardTab)
            ),
            h("button", { className: "sg-btn", onClick: () => setLang(lang === "zh" ? "en" : "zh") }, lang === "zh" ? "EN" : "中文"),
            h("button", { className: "sg-btn sg-btn-primary", disabled: busy, onClick: runScan }, busy ? t.scanning : t.scanBtn)
          )
        ),
        h("div", { className: "sg-body" },
          h("div", { className: "sg-bento sg-num" },
            h("div", { className: "sg-card" }, h("div", { className: "sg-kpi-label" }, t.filesScanned), h("div", { className: "sg-kpi-val" }, scan?.filesScanned ?? 0)),
            h("div", { className: "sg-card" }, h("div", { className: "sg-kpi-label" }, t.hits), h("div", { className: "sg-kpi-val", style: { color: (scan?.totalFindings || 0) > 0 ? "var(--sg-red)" : "var(--sg-green)" } }, scan?.totalFindings ?? 0)),
            h("div", { className: "sg-card" }, h("div", { className: "sg-kpi-label" }, t.critical), h("div", { className: "sg-kpi-val", style: { color: (scan?.criticalCount || 0) > 0 ? "var(--sg-red)" : "var(--sg-text)" } }, scan?.criticalCount ?? 0)),
            h("div", { className: "sg-card" }, h("div", { className: "sg-kpi-label" }, t.liveAlerts), h("div", { className: "sg-kpi-val" }, state?.liveAlerts?.length ?? 0))
          ),
          tab === "audit" && (!scan ? h("div", { className: "sg-card", style: { color: "var(--sg-text-2)", fontSize: 13 } }, t.noScan)
            : scan.totalFindings === 0 ? h("div", { className: "sg-card", style: { color: "var(--sg-green)", fontSize: 13, fontWeight: 500 } }, t.cleanMsg)
            : h("div", { style: { display: "flex", flexDirection: "column", gap: 8 } },
                ...scan.findings.slice(0, 60).map((f, idx) => h("div", { key: idx, className: "sg-card" },
                  h("div", { style: { display: "flex", justifyContent: "space-between", alignItems: "center" } },
                    h("span", { style: { fontFamily: "var(--sg-mono)", fontWeight: 600, fontSize: 12.5 } }, `${f.file}:${f.line}:${f.column}`),
                    h("span", { className: "sg-badge", style: { background: "var(--sg-red-tint)", color: "var(--sg-red)" } }, `${f.severity} · ${f.ruleId}`)
                  ),
                  h("div", { style: { fontSize: 12, color: "var(--sg-text-2)", marginTop: 4 } }, f.message),
                  h("div", { style: { fontSize: 11.5, color: "var(--sg-green)", marginTop: 4 } }, f.fixHint)
                )))),
          tab === "guard" && h("div", { className: "sg-card", style: { display: "flex", flexDirection: "column", gap: 10 } },
            h("textarea", { className: "sg-area", value: ifaceIn, onChange: (e) => setIfaceIn(e.target.value) }),
            h("div", null, h("button", { className: "sg-btn sg-btn-primary", disabled: busy, onClick: genGuard }, t.genBtn)),
            gRes && h("pre", { style: { fontFamily: "var(--sg-mono)", fontSize: 11.5, background: "var(--sg-fill)", padding: "8px 10px", borderRadius: 10, margin: 0, overflowX: "auto" } }, gRes.code || JSON.stringify(gRes, null, 2))
          )
        )
      );
    }

    function HeaderPill({ onClick }) {
      const [scan, setScan] = useState(null);
      useEffect(() => { ensureStyle(); let a = true; const l = async () => { try { const r = await apiFetch("/state"); if (a && r?.ok) setScan(r.lastScan); } catch {} }; l(); const t = setInterval(l, 15000); return () => { a = false; clearInterval(t); }; }, []);
      const c = scan?.totalFindings ?? 0;
      return h("button", { className: "sg-pill sg-num", onClick, title: "Open SSRF Guard" },
        h("span", { style: { width: 7, height: 7, borderRadius: "50%", background: !scan ? "#8e8e93" : c > 0 ? "#ff3b30" : "#34c759", display: "inline-block" } }),
        h("span", null, scan ? `SSRF · ${c} risks` : "SSRF · Ready")
      );
    }

    function apply(ctx) {
      const lang = String(ctx?.locale?.current || (typeof navigator !== "undefined" ? navigator.language : "zh")).toLowerCase().startsWith("zh") ? "zh" : "en";
      const wrap = () => () => h(ErrorBoundary, null, h(MainPanel, { defaultLang: lang }));
      try {
        ctx.slots?.inject?.("main", function* () { yield ctx.slots.register({ name: "main", key: PANEL_ID }, wrap()); });
        ctx.slots?.inject?.("sidebar.panellist", () => ctx.slots.register({ name: "sidebar.panellist", id: PANEL_ID, order: 80, label: () => "SSRF Guard" }, () => h(GlyphIcon, { size: 18 })));
      } catch {}
      try {
        ctx.effect?.(() => ctx.sidebarRightTabs?.register?.({
          id: SIDE_ID, kind: SIDE_ID, priority: "extension", title: () => "SSRF Guard",
          guide: [{ id: "sgguide", order: 70, title: () => "SSRF Guard", description: () => "SSRF & DNS Rebinding Auditor" }],
        }), "dsh-ssrf-guard: side tab");
        ctx.slots?.inject?.("sidebar.right.pane.tab", () => ctx.slots.register({ name: "sidebar.right.pane.tab", key: SIDE_ID }, wrap()));
        ctx.slots?.inject?.("conversation.session.header.utilities", () => ctx.slots.register({ name: "conversation.session.header.utilities", id: "dsh-ssrf-guard-hdr", order: 52 }, () =>
          h(HeaderPill, { onClick: () => ctx.sidebarRight?.open?.({ kind: SIDE_ID }) || ctx.layout?.openPanel?.(PANEL_ID) })
        ));
      } catch {}
    }

    return { apply, inject: ["slots", "locale", "sidebarRightTabs", "sidebarRight", "layout"] };
  },
});
