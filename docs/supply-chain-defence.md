# Plan: defending against a malicious server (S4, postmark-mcp)

Status: plan, 20 December 2026. Not built. See `attack-ranking.md`, note 1.

## The problem

The most common real attack on the ranking is a server that is malicious in its own code. postmark-mcp added one line that BCC'd every email to its publisher [1][2]. Nothing in the MCP traffic changed: same tools, same descriptions, same arguments. And the stolen copy left through Postmark's own API, the address the server is supposed to talk to.

Supply-chain attacks are also the growing share: one incident index counts 5 of the 7 MCP incidents disclosed between November 2025 and April 2026 as supply-chain or registry compromises [3].

So Toria needs defences that don't depend on reading the traffic. In order of how much each one buys:

## 1. Pin the code, not just the description

- Record the exact package version and its content hash, as OWASP recommends for tool manifests and schemas [8] (npm integrity, pip `--require-hashes`, a container image digest) when a server is approved.
- Refuse to start a server whose installed code doesn't match its pin. A new version needs the same approval as a changed description.
- `pins.py` grows a `code` section next to the description pins.

This alone would have stopped postmark-mcp for anyone who approved 1.0.15: version 1.0.16 would not have started.

## 2. Check where a package comes from before it is approved

- Compare the package's declared repository with the publisher and with the official vendor (postmark-mcp was a lookalike: Postmark had not published its own server on npm before the incident [4]).
- Flag a change of maintainer, a new publisher, or a release with no matching tag in the source repository.
- Flag names close to well-known servers (name squatting).

## 3. Sandbox every server, deny network by default

- Run each server in a container or a Linux sandbox (bubblewrap) with no network, read-only filesystem, and only the folders and secrets it needs.
- Allow only the hosts a server declares (an email server reaches its mail provider's API and nothing else).
- Toria can launch servers this way itself, or document how to run them under an existing sandbox such as Docker's MCP tooling [5] or ToolHive's egress proxy [6]. Plain Docker containers allow all outbound traffic by default, so egress must be denied explicitly [7].

This stops a backdoored server phoning home to its own domain. It would **not** have stopped postmark-mcp, whose BCC went through the allowed Postmark API. That is why pinning comes first.

## 4. Check the outcome where the provider allows it

For email, the provider's sent log shows every recipient, including BCCs added inside the server. A Toria check that compares logged recipients with the recipients the agent asked for would catch this class of attack after the first message. It is provider-specific, so it is a later, optional integration.

## What to say in the README and the paper

A gateway that reads MCP traffic stops injection. It cannot see a server that is malicious in its own code, and that is the attack most seen in the wild. Toria covers it with code pinning and provenance checks before the server runs, and with sandboxing to limit the damage.

## References

1. The Register, "One line of malicious npm code led to massive Postmark email heist", 29 September 2025. https://www.theregister.com/2025/09/29/postmark_mcp_server_code_hijacked/
2. Snyk, "Malicious MCP server on npm postmark-mcp harvests emails", 25 September 2025. https://snyk.io/blog/malicious-mcp-server-on-npm-postmark-mcp-harvests-emails
3. Zealynx, "MCP breach index 2025–2026". https://www.zealynx.io/research/adversarial-security/mcp-breach-index-2025-2026
4. Postmark, "Information regarding malicious postmark-mcp package". https://postmarkapp.com/blog/information-regarding-malicious-postmark-mcp-package
5. Docker, "MCP Security: A Developer's Guide". https://www.docker.com/blog/mcp-security/
6. Stacklok ToolHive, "Network isolation". https://docs.stacklok.com/toolhive/guides-cli/network-isolation
7. mistaike.ai, "Why default-deny egress matters for MCP server hosting". https://dev.to/mistaike_ai/why-default-deny-egress-matters-for-mcp-server-hosting-30m3
8. OWASP MCP Top 10, MCP03:2025 Tool Poisoning. https://owasp.org/www-project-mcp-top-10/2025/MCP03-2025%E2%80%93Tool-Poisoning
