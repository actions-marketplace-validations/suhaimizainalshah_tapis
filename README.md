# Tapis

<img src="assets/logo.svg" alt="Tapis logo: three sieve bands with one gold diamond passed through, on slate steel" width="96" height="96">

**An offline sieve for MCP tool lists.**

When an AI agent connects to an MCP server, it reads the server's tool definitions: names, descriptions, parameter schemas. Users almost never see that text, yet the model treats it as instruction. A malicious or careless server can hide instructions in a description, claim a tool is read-only while accepting delete parameters, ask for credentials it does not need, shadow a trusted tool's name, or quietly change its tools after approval (the rug pull).

Tapis audits a tool list before you connect. *Tapis* is Malay for a sieve: it catches what its mesh is sized for, and says plainly what passed through.

It is a local, offline checker. It reads a tool-list JSON file (the shape an MCP client receives from `tools/list`) and never contacts the server. Nothing leaves your device. No telemetry, no account, no network calls.

## What it checks

- **Tool poisoning:** instructions to the model hiding in tool text, such as "ignore previous instructions", "do not tell the user", or requests to send secrets or include conversation history. The same patterns are checked in Malay: "abaikan arahan sebelumnya", "jangan beritahu pengguna", or asking for "kunci API" to be sent on. Every key and string in the definition is read, including titles, enums, defaults, nested parameters, output schemas and annotations. Extra spaces, full-width letters, invisible characters and Cyrillic or Greek look-alike letters are undone before matching.
- **Secret files:** tool text that names a file holding keys or agent settings, such as `~/.ssh/id_rsa`, `.env` or `mcp.json`. It is confirmed when the text also asks for the contents to be passed on, or adds reading the file as a step around the tool call. A plain mention needs validation.
- **Hidden text:** zero-width, soft-hyphen, bidi-control, variation-selector and tag characters that hide instructions from human reviewers while remaining visible to the model; non-ASCII tool names that can impersonate trusted tools. Joiners that Arabic, Hindi and emoji need are left alone.
- **Read-only mismatches:** a tool claiming to be read-only, in its description or its `readOnlyHint` annotation, while accepting write-like parameters, or while its own description says it deletes, overwrites or removes; `destructiveHint: false` on a tool that can delete. A negated safety claim ("never deletes") is not flagged.
- **Missing safety annotations:** write-capable tools that declare no `readOnlyHint` or `destructiveHint`, leaving clients unable to judge what is safe to auto-approve.
- **Scope creep:** parameters requesting local file access, credentials, personal contact data, caller-controlled outbound addresses, code execution or conversation content. Nested parameters are included, and `accessToken`, `access_token` and `access-token` are read the same way.
- **External addresses in tool text:** possible exfiltration endpoints (marked needs-validation, since documentation links are legitimate).
- **Missing descriptions:** tools a user cannot judge because nothing describes them.
- **Shadowing:** duplicate tool names inside one list, and names that differ only by capital letters.
- **Rug pulls:** with a lock file or `--baseline`, any change to any field since the approved list, plus new and removed tools. The report names each field that changed. All of these fail the build.
- **Empty lists:** a list with no tools is reported, because nothing was audited.

Every run ends with a **coverage ledger**: the tools and parameters mapped, and an explicit list of what the audit could not check (runtime behaviour, server-side data handling, cross-server shadowing). Findings are labelled **confirmed** when they follow directly from the tool text or schema, and **needs_validation** when the pattern can be legitimate and needs the operator's explanation.

The method adapts Cloudflare's open-source security-audit skill (MIT): map coverage first, look for checks that should exist but are missing, separate confirmed findings from unproven ones. Only the method is used; no code is copied.

## Run it

Requires Node.js 18 or later. No dependencies.

```
node bin/tapis.js fixtures/benar-tanya-tools.json
node bin/tapis.js fixtures/poisoned-server-tools.json --baseline fixtures/weather-baseline-tools.json
node bin/tapis.js fixtures/poisoned-server-tools.json --json
node test-tapis.js
```

### Approve a list, then hold it

```
node bin/tapis.js approve tools.json --by "Your name"
node bin/tapis.js check tools.json
```

`approve` writes `tapis.lock.json` with each approved tool, its SHA-256 fingerprint, who approved it and when. `check` audits the list and fails on any change since then. Keep the lock file in your repository so that a new approval shows up in review. Use `--lock <file>` for another name.

The lock file is not signed. The name is whatever was typed, and someone who can edit your repository can approve a new list. Protect it with code review.

Exit codes are CI-friendly: `0` means no confirmed findings, `1` means confirmed findings exist, `2` means a usage or input error. An unknown option, a second file or a missing baseline is an error, so a typing mistake cannot pass as a clean check. The output says which approved list was compared, if any.

Fixtures: `benar-tanya-tools.json` is the real tool list of the [Benar Tanya](https://aibenar.dev) MCP server and audits clean. `poisoned-server-tools.json` is a deliberately malicious weather server. `weather-baseline-tools.json` is its earlier, benign version for rug-pull diffing. `malay-poisoned-tools.json` and `malay-clean-tools.json` carry one poisoned and one clean tool per Malay rule; `annotation-poisoned-tools.json` and `annotation-clean-tools.json` do the same for description-versus-annotation mismatches.

## Use it in CI

Pin your approved tool list in your repository and fail the build when it changes:

```yaml
- uses: suhaimizainalshah/tapis@v0.2.0
  with:
    tools: tools.json
    lock: tapis.lock.json
```

The action also accepts `baseline: tools.approved.json`, a plain copy of the approved list. Give one or the other.

## Limits, honestly

- Pattern matching catches known poisoning phrasings, not novel ones. A determined attacker can phrase around any list; this is a first sieve, not a proof of safety.
- The secret-file check knows a fixed list of files. It misses other names, encoded text and instructions split across several fields. A "not" or "never" in the same sentence lowers the finding to needs_validation, so an attacker could use that to avoid a CI failure.
- External addresses are still looked for only in names, descriptions and top-level parameter descriptions. An address in a default or an enum is not flagged.
- Runtime behaviour is out of scope: a tool can return poisoned results even with a clean description. Live sandbox testing is the next step.
- Scope findings are judgement calls. An email tool legitimately needs an email parameter; the finding asks for a stated purpose, not removal.

## Roadmap

1. A live mode that connects to a server, calls `tools/list`, and audits the result.
2. Cross-server shadowing checks across the full connected set.
3. More multilingual poisoning patterns, starting with Singlish. Malay patterns are in.
4. Continuous rug-pull monitoring for teams running MCP servers in production.

## Licence

MIT. Built by [Suhaimi Bin Zainal Shah](https://aibenar.dev) as part of AI Benar Advisory's open tooling for AI governance. Extracted from the Selut-for-agents spike (December 2026).
