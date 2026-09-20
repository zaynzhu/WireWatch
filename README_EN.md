<div align="center">

# 📡 WireWatch

[Documentation](#-documentation) | [Quick Start](#-quick-start) | [Contributing](#-contributing) | [License](LICENSE)

</div>

<div align="center">

[中文](README.md) | [English](README_EN.md)

</div>

<div align="center">

![License](https://img.shields.io/github/license/zaynzhu/WireWatch?style=for-the-badge)
![Stars](https://img.shields.io/github/stars/zaynzhu/WireWatch?style=for-the-badge)
![Forks](https://img.shields.io/github/forks/zaynzhu/WireWatch?style=for-the-badge)
![Issues](https://img.shields.io/github/issues/zaynzhu/WireWatch?style=for-the-badge)
![Last Commit](https://img.shields.io/github/last-commit/zaynzhu/WireWatch?style=for-the-badge)
![Release](https://img.shields.io/github/v/release/zaynzhu/WireWatch?style=for-the-badge)

</div>

---

A local HTTP/HTTPS man-in-the-middle proxy with a real-time dashboard that **shows what the AI coding tool you're using actually sends out** -- conversations, headers, sensitive fields, all decrypted, visualized, auditable.

> [!TIP]
> WireWatch runs a local proxy on port 18888, decrypts HTTPS with a self-signed CA, and streams every proxied request to a React dashboard.
> It flags anomalous requests (scan paths, 4xx/5xx, rare domains) and suspicious exfiltrated fields (tokens, device IDs, geo, user IDs).
> Sensitive values are masked in the dashboard so WireWatch itself never becomes a second leak source.

---

## ✨ Features

- **HTTPS MITM Decryption** -- Built on http-mitm-proxy; auto-generates a self-signed CA and dynamically signs per-domain certs to decrypt all HTTPS traffic
- **Real-time Dashboard** -- Hand-written React table + per-host bar chart, WebSocket streaming, history survives page refresh
- **Request Detail Panel** -- Click any request to inspect full request/response headers and body; gzip/br auto-decompressed, SSE stitched into readable conversation, sensitive values masked before display
- **Anomaly Marking** -- Scan paths, non-success status, oversized, rare domains, odd methods; red/grey graded so real signals aren't drowned
- **Sensitive Field Detection** -- Catches token / device ID / geo / user ID / hostname exfiltration; auth headers are exempt, only genuinely suspicious fields are flagged
- **SSE Streaming Assembly** -- Stitches Claude's streaming responses (`text/event-stream`) into readable text so you see the tool's replies in the dashboard
- **WebSocket Capture** -- Generic WS traffic support for tools that use WebSockets
- **Seamless Onboarding** -- PowerShell adaptive function: just type `claude` as usual and it auto-routes through the proxy
- **Cross-platform** -- Works on Windows / macOS / Linux with platform-specific CA install guidance

---

## 🚀 Quick Start

```bash
git clone https://github.com/zaynzhu/WireWatch.git
cd WireWatch
npm install
npm run dev
```

The proxy listens on `18888`, the dashboard runs at `http://localhost:5173`. On first start a self-signed CA is generated under `.mitm-ca/`.

Route your target tool through the proxy (Claude Code example, PowerShell):

```powershell
# One-time: install the adaptive claude function into your PowerShell profile
.\setup\install-profile.ps1
# After reopening the terminal, claude auto-routes through the proxy
claude --dangerously-skip-permissions
```

---

## 📦 Installation

### npm (from source)

```bash
git clone https://github.com/zaynzhu/WireWatch.git
cd WireWatch
npm install
npm run dev
```

### Run backend + dashboard

```bash
npm run dev          # starts proxy(18888) + Vite dashboard(5173) together
npm run dev:proxy    # proxy only
npm run dev:dash     # dashboard only
```

### Requirements

- Node.js >= 18
- npm
- Target tool must honor the `HTTPS_PROXY` env var (Claude Code does)

---

## 💡 Usage

### Audit Claude Code's real outbound traffic

```powershell
# Install the adaptive function once (persistent)
.\setup\install-profile.ps1
# Reopen terminal; with WireWatch running, claude auto-routes through the proxy
claude --dangerously-skip-permissions
```

The dashboard shows requests to the chat endpoint, telemetry, sensitive field exfiltration (e.g. `device_id`), and Claude's streamed replies.

### Route any Node tool through the proxy manually

```bash
# Cross-platform helper (use .sh on macOS/Linux, .ps1 on Windows)
./run-target.sh node your-tool.js
```

### Verify the decryption chain with curl

```bash
# Plaintext HTTP
curl -x http://localhost:18888 http://example.com
# HTTPS decryption (install CA or use --cacert)
curl -x http://localhost:18888 --cacert .mitm-ca/certs/ca.pem https://example.com
```

---

## 📚 Documentation

| Topic | Description |
|-------|-------------|
| [Proxy & CA](proxy/server.js) | Proxy server; writes runtime config to `~/.wirewatch/runtime.json` on start |
| [Sensitive-field rules](proxy/analyzer.js) | Anomaly signals, LEAK rules, masked summaries, SSE parsing |
| [CA install guide](proxy/ca-guide.js) | Cross-platform CA install (Windows certutil / macOS Keychain / Linux ca-certificates) |
| [Adaptive claude function](setup/claude-ww.ps1) | Reads runtime.json and auto-injects proxy env vars |
| [Dashboard components](dashboard/src) | Table, bar chart, WebSocket reconnect with replay |

---

## ⚠️ Known Limitations

- **Certificate-pinning tools can't be captured** -- http-mitm-proxy can't bypass programs with hardcoded cert fingerprints
- **System-proxy mode (non-TUN) upstream bypasses Clash** -- Node doesn't read system proxy, so WireWatch's upstream goes direct; use TUN mode for full compatibility
- **Target tool must read `HTTPS_PROXY`** -- Tools that ignore env vars won't route through; Claude Code reads it
- **CA private key safety** -- `.mitm-ca/` holds the CA private key; theft enables forging arbitrary HTTPS. It's gitignored -- never share it

---

## 🤝 Contributing

Contributions are welcome! Please follow these steps:

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/your-feature`)
3. Commit your changes (`git commit -m 'feat: add some feature'`)
4. Push to the branch (`git push origin feature/your-feature`)
5. Open a Pull Request

### Development Setup

```bash
git clone https://github.com/zaynzhu/WireWatch.git
cd WireWatch
npm install
npm run dev
```

---

## ⭐ Star History

<a href="https://star-history.com/#zaynzhu/WireWatch&Date">
 <picture>
   <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/svg?repos=zaynzhu/WireWatch&type=Date&theme=dark" />
   <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/svg?repos=zaynzhu/WireWatch&type=Date" />
   <img alt="Star History Chart" src="https://api.star-history.com/svg?repos=zaynzhu/WireWatch&type=Date" />
 </picture>
</a>

---

## 🙏 Contributors

<a href="https://github.com/zaynzhu/WireWatch/graphs/contributors">
 <img src="https://contrib.rocks/image?repo=zaynzhu/WireWatch" />
</a>

---

## 📄 License

This project is licensed under the [MIT License](LICENSE) -- see the [LICENSE](LICENSE) file for details.