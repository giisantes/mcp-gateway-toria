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

## Money and consolidation (checked 20 December 2026)

- **Startups are well funded.** Runlayer (gateway, threat detection, observability) raised an $11M seed in November 2025 and a $30M Series A, $42M in total [10][11]. Obot raised a $35M seed for an open-source MCP gateway [12]. Helmet Security raised $9M [13] and Archestra $3.3M [14].
- **Big companies are buying.** Snyk bought Invariant Labs, the team that named tool poisoning and rug pulls, in June 2025; Invariant had about 10 staff and no disclosed outside funding [15][16]. Palo Alto Networks bought Koi, the firm that found postmark-mcp, and built it into Cortex XDR as "Agentic Endpoint Security" [17][18].
- **The free baseline is high.** Docker's MCP Gateway is open source (MIT), runs each server in its own container, and has secret blocking, signature checks and programmable interceptors that can block calls before and after they run [19][20].
- TechCrunch notes that the gateway is already the most common type of MCP security product [10].

## Can Toria compete?

Not as another enterprise MCP gateway: that market has funded teams with sales staff, and a free open-source option from Docker. A student project won't win on features or distribution there.

It can compete as a **research-led project**, which is the path Invariant took: a small team that published the attacks, built open tools, and became valuable for its research [15][16]. Realistic positions:

1. **Independent evaluation.** Publish repeatable tests of how well gateways (Toria, Docker's interceptors, others) stop the ranked attacks, with false-alarm rates. Vendors rarely publish this, and an independent benchmark is credible exactly because it isn't selling a gateway.
2. **Build on Docker, not against it.** Ship Toria's detection (cross-server data flow, description pinning, code pinning) as interceptors for Docker's gateway, so users get it without switching.
3. **Developers and small teams.** Local-first, open source, no sales call.

Whatever happens commercially, the research, the evaluation and the open-source code are strong evidence for cyber graduate roles, a master's and the paper.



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
10. TechCrunch, "MCP AI agent security startup Runlayer launches with 8 unicorns, $11M", 17 November 2025. https://techcrunch.com/2025/11/17/mcp-ai-agent-security-startup-runlayer-launches-with-8-unicorns-11m-from-khoslas-keith-rabois-and-felicis
11. TAMradar, "Runlayer raises $30M Series A for enterprise MCP platform". https://www.tamradar.com/funding-rounds/runlayer-series-a-30m
12. SiliconANGLE, "Obot AI raises $35M", 23 September 2025. https://siliconangle.com/?p=712218
13. SiliconANGLE, "Helmet Security lands $9M", 4 December 2025. https://siliconangle.com/?p=723692
14. SiliconANGLE, "Archestra raises $3.3M", 14 August 2025. https://siliconangle.com/?p=707074
15. Snyk, "Snyk acquires Invariant Labs", 24 June 2025. https://snyk.io/news/snyk-acquires-invariant-labs-to-accelerate-agentic-ai-security-innovation
16. BankInfoSecurity, "Agentic AI security gets fuel with Snyk's Invariant Labs buy". https://www.bankinfosecurity.com/agentic-ai-security-gets-fuel-snyks-invariant-labs-buy-a-28789
17. Palo Alto Networks, "Securing the agentic endpoint" (Koi acquisition completed), 17 February 2026. https://www.paloaltonetworks.com/blog/2026/02/securing-the-agentic-endpoint
18. Palo Alto Networks, "Reinventing endpoint security with Cortex XDR One", October 2026. https://www.paloaltonetworks.com/blog/2026/10/reinventing-endpoint-security-with-cortex-xdr-one.md/
19. Docker, "Docker MCP Gateway: open source, secure infrastructure for agentic AI", 9 July 2025. https://www.docker.com/blog/docker-mcp-gateway-secure-infrastructure-for-agentic-ai/
20. Geekflare, "Docker MCP Gateway review". https://geekflare.com/open-source/docker-mcp-gateway/
