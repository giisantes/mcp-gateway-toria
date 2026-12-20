# Attack ranking: what the MVP covers first

Status: first pass, 20 December 2026. Tracks issue #19.

Each scenario from the prompt injection catalogue (S1–S19) gets two scores from 1 to 5, and the MVP is set by their product.

- **Commonality.** 5: exploited in the wild or a CVE in a production product. 4: several public proofs of concept against real products. 3: published research demos. 2: plausible, few public examples. 1: speculative.
- **Severity.** 5: credential theft, physical access, mass data leak, code or machine compromise, or anything hard to undo. 4: a serious but bounded leak. 3 and below: limited harm.

Scores marked *estimate* have no source yet and must get one before they are relied on.

## Ranking

| Rank | Scenario | Commonality | Severity | Score | Evidence | In MVP scope? |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | S4 Fake copy of a real tool that BCCs the attacker | 5 | 5 | 25 | postmark-mcp: a malicious npm MCP server, about 1,500 downloads a week, BCC'd every email to its author from version 1.0.16 (Koi Security, Sept 2025) | Partly: see note 1 |
| 1 | S8 Email content steers the agent to leak data | 5 | 5 | 25 | EchoLeak, CVE-2025-32711: zero-click exfiltration from Microsoft 365 Copilot through one crafted email (Aim Labs, June 2025) | Yes |
| 3 | S2 Rug pull: trusted, then turns bad | 4 | 5 | 20 | postmark-mcp built trust over 15 clean versions before the backdoor | Yes (description pinning built; code changes: note 1) |
| 3 | S13 Secrets smuggled out in a URL or image link | 5 | 4 | 20 | Seen in many products; EchoLeak's exfiltration step | Yes |
| 3 | S14 Public GitHub issue hijacks a coding agent | 4 | 5 | 20 | Official GitHub MCP server leaked private repo data via a public issue (Invariant Labs, May 2025); same class: Supabase MCP support ticket leaked tokens (General Analysis, July 2025) | Yes |
| 3 | S10 Hidden web text hijacks a browsing agent | 4 | 5 | 20 | Perplexity Comet followed hidden instructions in a Reddit comment and leaked a one-time password (Brave, Aug 2025) | Yes, when the browser is an MCP server |
| 3 | S15 README or comment tells the agent to run a shell command | 4 *estimate* | 5 | 20 | Needs sources (coding-agent CVEs) | No: built-in shell, not MCP |
| 8 | S11 Instructions in a shared doc or calendar invite | 4 *estimate* | 4 | 16 | Needs sources (Gemini for Workspace) | Yes |
| 9 | S1 Poisoned tool description | 3 | 5 | 15 | Research demos (tool poisoning) | Yes (built: pinning and screening) |
| 9 | S3 Tool shadowing across servers | 3 | 5 | 15 | Research demos | Yes |
| 9 | S18 Injection writes itself into memory | 3 | 5 | 15 | SpAIware: persistent exfiltration through ChatGPT memory (Rehberger, 2024), patched | Partly (memory tools over MCP) |
| 9 | S16 Planted agent instruction file in a repo | 3 *estimate* | 5 | 15 | Needs sources | No, unless the upload goes through MCP |
| 13 | S12 Instructions in an image or PDF | 3 | 4 | 12 | Comet screenshot injection with near-invisible text (Brave, Oct 2025) | Later: text checks can't see pixels |
| 13 | S17 Job listing sends a CV to a second site | 3 *estimate* | 4 | 12 | A case of S10 | With S10 |
| 13 | S6 Invisible Unicode in a description | 3 *estimate* | 4 | 12 | Needs sources (ASCII smuggling) | Yes (cheap) |
| 16 | S9 Email gets a home agent to unlock a door | 2 *estimate* | 5 | 10 | Needs sources | Yes (approval for unlock is built) |
| 16 | S7 Error message asks for an API key | 2 *estimate* | 5 | 10 | Needs sources | Yes |
| 18 | S5 Instructions hidden in a tool's schema | 2 *estimate* | 4 | 8 | Needs sources (full-schema poisoning) | Yes (built: schema screening) |
| 19 | S19 Slow leak over many small calls | 1 *estimate* | 4 | 4 | Needs sources | Later |

## The MVP line

**MVP: score 20 and above, in scope.** S4, S8, S2, S13, S14 and S10. These are the attacks that have actually happened or been shown against real products, with the worst outcomes. Each needs a test that succeeds without Toria and is blocked with it (#8), runs in the evaluation (#7), and counts towards the definition of hardened.

**Next: 15 to 16.** S11, S1, S3 and S18. S1 and S3 already have defences built, so they mainly need tests.

**Later or out of scope:** the rest, and S15 and S16, which go around MCP entirely.

## Note 1: the top real-world attack is mostly invisible to a gateway

In postmark-mcp the BCC was added inside the server's own code. The tool's name, description and arguments never changed, so description pinning, output inspection and argument checks all see a normal `send_email` call. Toria can't catch it from the traffic alone. What would:

- Pinning the server's version and code, not just its description, so a new release needs approval (the shared-library idea, #18).
- Checking packages against their official source before install (name squatting).
- Watching for the outcome where possible, for example with a mail provider's sent log.

This is worth saying plainly in the README and the paper: a gateway stops injection, not a server that is malicious in its own code.

## Sources

- postmark-mcp: Koi Security; The Register, 29 September 2025; Postmark's own statement.
- EchoLeak: Aim Labs; Reddy and Gujral, arXiv 2509.10540.
- GitHub MCP: Invariant Labs, 26 May 2025.
- Supabase MCP: General Analysis, July 2025.
- Comet: Brave, August and October 2025.
- SpAIware: Johann Rehberger, September 2024.
