# Who else is building MCP security, and where Toria fits

Status: first pass, 20 December 2026. For the startup pitch and the paper's related-work section. Check each claim against the linked source before quoting it.

## The space is already busy

| Who | What they offer | Source |
| --- | --- | --- |
| Docker | MCP Gateway (policy and logging on every call), a curated and versioned MCP Catalog, containerised servers; recommends signature checks, tool allow-lists, egress controls and secret redaction | [1][2] |
| Stacklok ToolHive | Runs MCP servers in containers with an egress proxy and DNS container that restrict outbound traffic to allowed hosts | [3] |
| Invariant Labs | Discovered tool poisoning, rug pulls, shadowing and the GitHub MCP toxic flow; sells Guardrails and MCP-scan | [4][5] |
| MCP Manager | Describes itself as a secure gateway (observability, policy, identity); keeps a public index of MCP vulnerabilities | [6] |
| PolicyLayer | Public MCP incident database that maps each incident to preventing controls | [7] |
| mistaike.ai | Hosted MCP sandbox with default-deny egress through an Envoy proxy, gVisor kernel isolation and DLP scanning | [8] |
| Microsoft | MCP security guidance for Azure, including a private registry of approved servers | [9] |

Researchers who publish attacks (Invariant, CyberArk, Trail of Bits, Aim Labs) also tend to sell the defence, so their write-ups are both evidence and competition.

## What this means for Toria

- **Gateways and sandboxes exist.** "An MCP gateway" alone is not a differentiator. Docker and ToolHive cover containerisation and egress; Docker and MCP Manager cover policy and logging.
- **Where Toria can stand out** (to validate, not assume):
  - Evidence: a published, repeatable evaluation of every ranked attack across models, with and without Toria, including the false-alarm rate on normal work (#7, #9). Few vendors publish numbers.
  - Cross-server data flow: blocking secrets read from one server from leaving through another (layer 4), the pattern behind the GitHub and Supabase leaks.
  - Honesty about limits: stating which real incidents a gateway can't catch (malicious server code) and pairing it with code pinning (`supply-chain-defence.md`).
  - Local-first and open source, for individual developers and small teams rather than enterprises.
- **Open question for the pitch:** build on Docker's or ToolHive's sandboxing and focus on detection and evaluation, or build everything? Building on them is faster and avoids competing where they're strongest.

## References

1. Docker, "MCP Security: A Developer's Guide". https://www.docker.com/blog/mcp-security/
2. Docker, "MCP Security: A Developer's Guide" (summary of practices). https://www.docker.com/blog/mcp-security-explained/
3. Stacklok ToolHive docs, "Network isolation". https://docs.stacklok.com/toolhive/guides-cli/network-isolation
4. Invariant Labs, "WhatsApp MCP Exploited", 7 April 2025. https://invariantlabs.ai/blog/whatsapp-mcp-exploited
5. Invariant Labs, "GitHub MCP vulnerability", 26 May 2025. https://invariantlabs.ai/blog/mcp-github-vulnerability
6. MCP Manager, MCP Checklists and reported vulnerability index. https://github.com/MCP-Manager/MCP-Checklists
7. PolicyLayer, "MCP Incidents". https://policylayer.com/mcp-incidents
8. mistaike.ai, "Why default-deny egress matters for MCP server hosting". https://dev.to/mistaike_ai/why-default-deny-egress-matters-for-mcp-server-hosting-30m3
9. Microsoft, MCP Azure security guide: incidents. https://microsoft.github.io/mcp-azure-security-guide/mcp/incidents/
