# dsh-ssrf-guard

Zero-token SSRF, cloud-metadata & DNS-rebinding outbound request auditor for JS/TS and Python: flags user-controlled URLs passed to fetch/axios/http.get/requests/httpx/urlopen, redirect-following bypasses, non-HTTPS schemes, and unpinned DNS checks, plus a private-CIDR & DNS-pinning safeFetch generator.

Built for **DeepSeek Harness (`dsh`)**: zero npm dependencies, zero LLM tokens, owner-only API routes.

## Agent tools

- `ssrf_guard_scan`: Scan JS/TS and Python files for SSRF hazards: user-controlled URLs in fetch/axios/requests/httpx/urlopen, redirect-follow bypasses, weak URL substring checks, dangerous URL schemes, and unpinned DNS lookups.
- `ssrf_guard_generate_fetcher`: Generate DNS-resolving, private-CIDR/metadata blocking safeFetch (Node.js) and safe_urlopen (Python) helpers from comma-separated allowed hosts.

## Develop

```bash
npm run check
```

## License

MIT
