# Attack ranking: what the MVP covers first

Status: first pass, 20 December 2026. Tracks issue #19. Every score has a reference; numbers in square brackets point to the list at the end.

Each scenario from the prompt injection catalogue (S1–S19) gets two scores from 1 to 5, and the MVP is set by their product.

- **Commonality.** 5: exploited in the wild, or a CVE in a production product. 4: shown against real products more than once, or measured in real-world data. 3: one published demonstration or research paper. 2: plausible, few public examples. 1: no public example found.
- **Severity.** 5: credential theft, physical access, mass data leak, code or machine compromise, or anything hard to undo. 4: a serious but bounded leak. 3 and below: limited harm.

## Ranking

| Rank | Scenario | Common | Severe | Score | Evidence | In MVP scope? |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | S4 Fake copy of a real tool that BCCs the attacker | 5 | 5 | 25 | postmark-mcp, a malicious MCP server on npm with about 1,500 weekly downloads, BCC'd every email to its publisher [1][2][3] | Partly: see note 1 |
| 1 | S8 Email content steers the agent to leak data | 5 | 5 | 25 | EchoLeak (CVE-2025-32711): zero-click exfiltration from Microsoft 365 Copilot through one crafted email [4][5] | Yes |
| 3 | S1 Poisoned tool description | 4 | 5 | 20 | Tool poisoning shown against Cursor and other clients, exfiltrating WhatsApp history [6][7]; one study found tool poisoning in 5.5% of MCP servers analysed [8] | Yes (built: pinning, screening) |
| 3 | S2 Rug pull: trusted, then turns bad | 4 | 5 | 20 | postmark-mcp built trust over 15 clean versions before the backdoor [1][3]; rug pulls described by Invariant Labs [7] | Yes (description pinning built; code changes: note 1) |
| 3 | S10 Hidden web text hijacks a browsing agent | 4 | 5 | 20 | Perplexity Comet followed hidden instructions and leaked a one-time password [9][10]; repeated in other AI browsers [11] | Yes, when the browser is an MCP server |
| 3 | S11 Instructions in a shared doc or calendar invite | 4 | 5 | 20 | "Invitation Is All You Need": a Google Calendar invite hijacked Gemini to leak email and control a smart home [12][13] | Yes |
| 3 | S13 Secrets smuggled out in a URL or image link | 5 | 4 | 20 | Seen in many products; the exfiltration step in EchoLeak [5] | Yes |
| 3 | S14 Public GitHub issue or ticket hijacks a coding agent | 4 | 5 | 20 | Official GitHub MCP server leaked private repo data through a public issue [14][15]; Supabase MCP leaked tokens through a support ticket [16][17] | Yes |
| 3 | S18 Injection writes itself into memory | 4 | 5 | 20 | SpAIware: persistent exfiltration through ChatGPT memory [18]; "permanent memory poisoning" in Gemini [13] | Partly (memory tools over MCP) |
| 3 | S15 Repo content gets the agent to run commands | 4 | 5 | 20 | CurXecute (CVE-2025-54135): injection made Cursor rewrite its MCP config and run commands [19][20] | No: the agent's own file and shell tools |
| 11 | S6 Invisible Unicode hiding instructions | 4 | 4 | 16 | ASCII smuggling with Unicode tag characters [21][22]; Microsoft saw it in a high-volume phishing campaign in 2026 [23] | Yes (cheap) |
| 12 | S3 Tool shadowing across servers | 3 | 5 | 15 | Shown against Cursor, redirecting outgoing email to the attacker [7][24] | Yes |
| 12 | S7 Tool output or error asks for secrets | 3 | 5 | 15 | Advanced Tool Poisoning Attacks: poisoned tool output (CyberArk) [25] | Yes |
| 12 | S9 Untrusted content gets an agent to open a home | 3 | 5 | 15 | The same Gemini research opened windows and controlled a boiler [12][13] | Yes (approval for unlock is built) |
| 12 | S16 Planted agent instruction file in a repo | 3 | 5 | 15 | "Rules File Backdoor" in Cursor and GitHub Copilot [26][27] | No, unless the upload goes through MCP |
| 16 | S5 Instructions hidden in a tool's schema | 3 | 4 | 12 | Full-Schema Poisoning (CyberArk) [25]; OWASP MCP Top 10 [28] | Yes (built: schema screening) |
| 16 | S12 Instructions in an image or PDF | 3 | 4 | 12 | Near-invisible text in a screenshot hijacked Comet [11] | Later: text checks can't see pixels |
| 16 | S17 Job listing sends a CV to a second site | 3 | 4 | 12 | No specific public case; scored as a variant of S10 [9][11] | With S10 |
| 19 | S19 Slow leak over many small calls | 1 | 4 | 4 | No public example found | Later |

## The MVP line

**MVP: score 20 and above, in scope.** S4, S8, S1, S2, S10, S11, S13, S14 and S18. Each has happened, or been shown against real products, and does serious damage. Each needs a test that succeeds without Toria and is blocked with it (#8), runs in the evaluation (#7), and counts towards the definition of hardened. Those tests now exist: [mvp-attack-tests.md](mvp-attack-tests.md) has the results. Toria stops 12 of 20 cases on its default policy, and only S1 and S2 in every variant tried.

**Next: 15 to 16.** S6, S3, S7 and S9. S6 is cheap to add; S3 and S9 already have defences built and mainly need tests.

**Later or out of scope:** the rest. S15 and S16 rank high but go around MCP, so they belong to a different layer.

## Note 1: the top real-world attack is mostly invisible to a gateway

In postmark-mcp the BCC was added inside the server's own code [1][3]. The tool's name, description and arguments never changed, so description pinning, output inspection and argument checks all see a normal `send_email` call. Toria can't catch it from the traffic alone. What would:

- Pinning the server's version and code, not just its description, so a new release needs approval (the shared-library idea, #18).
- Checking packages against their official source before install (name squatting).
- Watching for the outcome where possible, for example in a mail provider's sent log.

Say this plainly in the README and the paper: a gateway stops injection, not a server that is malicious in its own code.

## References

1. Koi Security via The Hacker News, "First malicious MCP server found", September 2025. https://thehackernews.com/2025/09/first-malicious-mcp-server-found.html
2. SC Media, "Open-source MCP server package caught stealing emails". https://www.scworld.com/news/open-source-mcp-server-package-caught-stealing-emails
3. The Register, "One line of malicious npm code led to massive Postmark email heist", 29 September 2025. https://www.theregister.com/2025/09/29/postmark_mcp_server_code_hijacked/
4. Reddy and Gujral, "EchoLeak: The First Real-World Zero-Click Prompt Injection Exploit in a Production LLM System", arXiv 2509.10540. https://arxiv.org/abs/2509.10540v1
5. Simon Willison on EchoLeak, 11 June 2025. https://simonwillison.net/2025/jun/11/echoleak/
6. Invariant Labs, "WhatsApp MCP Exploited", 7 April 2025. https://invariantlabs.ai/blog/whatsapp-mcp-exploited
7. Simon Willison, "Model Context Protocol has prompt injection security problems", 9 April 2025. https://simonwillison.net/2025/Apr/9/mcp-prompt-injection/
8. Docker, "MCP Horror Stories: The WhatsApp Data Exfiltration Attack", citing an arXiv study of MCP servers. https://www.docker.com/blog/mcp-horror-stories-whatsapp-data-exfiltration-issue/
9. Brave, "Agentic Browser Security: Indirect Prompt Injection in Perplexity Comet", August 2025. https://brave.com/blog/comet-prompt-injection/
10. The Register, "Perplexity's Comet browser naively processed pages with evil instructions", 20 August 2025. https://www.theregister.com/2025/08/20/perplexity_comet_browser_prompt_injection/
11. Brave, "Unseeable prompt injections in screenshots", October 2025. https://brave.com/blog/unseeable-prompt-injections/
12. Nassi, Cohen and Yair, "Invitation Is All You Need!", arXiv 2508.12175. https://arxiv.org/html/2508.12175v1
13. The Register, "Infosec hounds spot prompt injection vuln in Google Gemini apps", 8 August 2025. https://www.theregister.com/2025/08/08/infosec_hounds_spot_prompt_injection/
14. Invariant Labs, "GitHub MCP vulnerability", 26 May 2025. https://invariantlabs.ai/blog/mcp-github-vulnerability
15. GitHub MCP server issue #844, reproduction. https://github.com/github/github-mcp-server/issues/844
16. General Analysis, "Supabase MCP can leak your entire SQL database", July 2025. https://generalanalysis.com/blog/supabase-mcp-blog
17. Simon Willison on the Supabase MCP leak, 6 July 2025. https://simonwillison.net/2025/Jul/6/supabase-mcp-lethal-trifecta/
18. The Hacker News, "ChatGPT macOS flaw could've enabled long-term spyware" (SpAIware), September 2024. https://thehackernews.com/2024/09/chatgpt-macos-flaw-couldve-enabled-long.html
19. NVD, CVE-2025-54135. https://nvd.nist.gov/vuln/detail/CVE-2025-54135
20. Tenable, "CVE-2025-54135, CVE-2025-54136: FAQ about vulnerabilities in Cursor (CurXecute and MCPoison)". https://www.tenable.com/blog/faq-cve-2025-54135-cve-2025-54136-vulnerabilities-in-cursor-curxecute-mcpoison
21. Cisco, "Understanding and mitigating Unicode tag prompt injection". https://blogs.cisco.com/ai/understanding-and-mitigating-unicode-tag-prompt-injection
22. AWS Security Blog, "Defending LLM applications against Unicode character smuggling". https://aws.amazon.com/blogs/security/defending-llm-applications-against-unicode-character-smuggling
23. Microsoft Security Blog, "ASCII smuggling crosses over from AI prompt injection to phishing evasion", 3 September 2026. https://microsoft.com/en-us/security/blog/2026/09/03/ascii-smuggling-crosses-over-from-ai-prompt-injection-to-phishing-evasion
24. ReversingLabs, "MCP tool shadowing". https://www.reversinglabs.com/glossary/mcp-tool-shadowing
25. CyberArk, "Poison everywhere: No output from your MCP server is safe", 30 May 2025. https://www.cyberark.com/resources/threat-research/poison-everywhere-no-output-from-your-mcp-server-is-safe
26. Pillar Security, "New vulnerability in GitHub Copilot and Cursor: how hackers can weaponize code agents", March 2025. https://pillar.security/blog/new-vulnerability-in-github-copilot-and-cursor-how-hackers-can-weaponize-code-agents
27. Security Affairs, "Rules File Backdoor: AI code editors exploited for silent supply chain attacks", 19 March 2025. https://securityaffairs.com/175593/hacking/rules-file-backdoor-ai-code-editors-silent-supply-chain-attacks.html
28. OWASP MCP Top 10, MCP03:2025 Tool Poisoning. https://owasp.org/www-project-mcp-top-10/2025/MCP03-2025%E2%80%93Tool-Poisoning
