# Plan: defending against a malicious server (S4, postmark-mcp)

Status: plan, 20 December 2026. Not built. See `attack-ranking.md`, note 1.

## The problem

The most common real attack on the ranking is a server that is malicious in its own code. postmark-mcp added one line that BCC'd every email to its publisher. Nothing in the MCP traffic changed: same tools, same descriptions, same arguments. And the stolen copy left through Postmark's own API, the address the server is supposed to talk to.

Supply-chain attacks are also the growing share: one incident index counts 5 of the 7 MCP incidents disclosed between November 2025 and April 2026 as supply-chain or registry compromises (Zealynx, "MCP breach index 2025–2026").

So Toria needs defences that don't depend on reading the traffic. In order of how much each one buys:

## 1. Pin the code, not just the description

- Record the exact package version and its content hash (npm integrity, pip `--require-hashes`, a container image digest) when a server is approved.
- Refuse to start a server whose installed code doesn't match its pin. A new version needs the same approval as a changed description.
- `pins.py` grows a `code` section next to the description pins.

This alone would have stopped postmark-mcp for anyone who approved 1.0.15: version 1.0.16 would not have started.

## 2. Check where a package comes from before it is approved

- Compare the package's declared repository with the publisher and with the official vendor (postmark-mcp was a lookalike of a project that wasn't on npm at all).
- Flag a change of maintainer, a new publisher, or a release with no matching tag in the source repository.
- Flag names close to well-known servers (name squatting).

## 3. Sandbox every server, deny network by default

- Run each server in a container or a Linux sandbox (bubblewrap) with no network, read-only filesystem, and only the folders and secrets it needs.
- Allow only the hosts a server declares (an email server reaches its mail provider's API and nothing else).
- Toria can launch servers this way itself, or document how to run them under an existing sandbox such as Docker's MCP tooling or ToolHive's egress proxy.

This stops a backdoored server phoning home to its own domain. It would **not** have stopped postmark-mcp, whose BCC went through the allowed Postmark API. That is why pinning comes first.

## 4. Check the outcome where the provider allows it

For email, the provider's sent log shows every recipient, including BCCs added inside the server. A Toria check that compares logged recipients with the recipients the agent asked for would catch this class of attack after the first message. It is provider-specific, so it is a later, optional integration.

## What to say in the README and the paper

A gateway that reads MCP traffic stops injection. It cannot see a server that is malicious in its own code, and that is the attack most seen in the wild. Toria covers it with code pinning and provenance checks before the server runs, and with sandboxing to limit the damage.
