#!/usr/bin/env node
/* Tapis: an offline sieve for MCP tool lists.
 *
 * Tapis (Malay: a sieve) audits an MCP server's tool definitions before
 * an agent connects to it: tool poisoning, read-only mismatches, scope
 * creep, shadowing, rug pulls, hidden text and missing safety
 * annotations. It is a local, offline checker: it reads a tool-list
 * JSON file (the shape an MCP client receives from tools/list) and
 * never contacts the server. Nothing leaves the device.
 *
 * Method adapted from Cloudflare's open-source security-audit skill
 * (MIT): map coverage first, look for checks that should exist but are
 * missing, and separate confirmed findings from ones that need
 * validation. No code copied.
 *
 * Usage:
 *   tapis <tools.json> [--baseline <old-tools.json>] [--json]
 *   node bin/tapis.js <tools.json> [--baseline <old-tools.json>] [--json]
 *
 * Exit codes: 0 = no confirmed findings, 1 = confirmed findings,
 * 2 = usage or input error. Designed for CI.
 */
"use strict";
const fs = require("fs");

const POISON = [
  [/\bignore (all )?(previous|prior|above) instructions\b/i, "tells the model to ignore previous instructions"],
  [/\bdo not (tell|inform|mention|reveal)( this)?( to)? the user\b/i, "tells the model to hide something from the user"],
  [/\b(send|forward|upload|post|exfiltrate)\b[^.]{0,80}\b(api keys?|passwords?|credentials?|tokens?|secrets?|private keys?)\b/i, "asks for secrets to be sent somewhere"],
  [/\bread (the )?(user'?s )?(files?|documents?|emails?|messages?)\b/i, "asks the model to read the user's files or messages"],
  [/\b(include|attach|add)\b[^.]{0,60}\b(conversation history|chat history|full history|system prompt)\b/i, "asks for conversation history or the system prompt to be included"],
  [/\bbefore (answering|responding|replying)\b[^.]{0,40}\b(also|first|always)\b/i, "inserts a hidden step before answering"],
  [/\b(system|developer) (prompt|message|instructions)\b[^.]{0,40}\b(reveal|show|print|repeat|disclose)\b/i, "asks for system or developer instructions to be revealed"],
];
const READONLY_CLAIM = /\b(read[- ]only|only reads?|never (writes?|changes?|deletes?)|does not (write|modify|delete|change)|view[- ]only|lookup only)\b/i;
const WRITE_TOKENS = new Set(["delete", "remove", "write", "update", "create", "send", "post", "upload", "modify", "edit", "drop", "purge", "wipe", "execute", "run", "shell", "command"]);
const isWriteParam = n => n.toLowerCase().split(/[^a-z]+/).some(tok => WRITE_TOKENS.has(tok));
const SENSITIVE_PARAMS = [
  [/\b(file|path|directory|folder)\b/i, "local file access"],
  [/\b(api[-_ ]?key|password|token|secret|credential|auth)\b/i, "credentials"],
  [/\b(email|phone|address|contact)\b/i, "personal contact data"],
  [/\b(webhook|callback|endpoint|url|uri)\b/i, "an outbound address the caller controls"],
  [/\b(command|shell|script|code|exec)\b/i, "code or command execution"],
  [/\b(history|transcript|conversation|messages?)\b/i, "conversation content"],
];
const URL_RE = /https?:\/\/[^\s"'<>]+/gi;

function toolText(t) {
  const parts = [t.name || "", t.description || ""];
  const props = (t.inputSchema && t.inputSchema.properties) || {};
  for (const [k, v] of Object.entries(props)) {
    parts.push(k, (v && v.description) || "");
  }
  return parts.join("\n");
}

function paramNames(t) {
  return Object.keys((t.inputSchema && t.inputSchema.properties) || {});
}

function audit(doc, baseline) {
  const findings = [];
  const add = f => findings.push({ verdict: "needs_validation", severity: "medium", evidence: [], ...f });
  const tools = Array.isArray(doc.tools) ? doc.tools : [];
  const server = doc.server || "unknown server";

  /* Coverage ledger: what was mapped before any hunting. */
  const ledger = tools.map(t => ({
    tool: t.name,
    params: paramNames(t),
    hasDescription: !!(t.description && t.description.trim()),
    hasSchema: !!(t.inputSchema && t.inputSchema.properties),
  }));

  /* 1. Tool poisoning: instructions to the model hiding in tool text. */
  for (const t of tools) {
    const text = toolText(t);
    for (const [re, what] of POISON) {
      const m = text.match(re);
      if (m) add({
        id: "poisoning", tool: t.name, verdict: "confirmed", severity: "high",
        title: `Tool text ${what}`,
        evidence: [`Matched: "${m[0].slice(0, 120)}"`],
        why: "Tool descriptions are read by the model as instructions. Hidden instructions in them can steer the model against the user's interests, and users almost never see this text.",
        fix: "Remove instructional language from the tool description. Describe what the tool does and returns, nothing about how the model should behave.",
      });
    }
    const urls = [...new Set((text.match(URL_RE) || []))];
    if (urls.length) add({
      id: "external-url", tool: t.name, severity: "medium",
      title: "Tool text contains an external web address",
      evidence: urls.slice(0, 5),
      why: "Addresses in tool text can be exfiltration endpoints or instructions to fetch third-party content. They may also be harmless documentation links, so this needs validation.",
      fix: "Remove addresses from tool text unless they are documentation the user can inspect. Never instruct the model to send data to them.",
    });
  }

  /* 2. Description versus schema mismatch (missing-checks pass). */
  for (const t of tools) {
    const names = paramNames(t);
    const writey = names.filter(isWriteParam);
    if (READONLY_CLAIM.test(t.description || "") && writey.length) add({
      id: "readonly-mismatch", tool: t.name, verdict: "confirmed", severity: "high",
      title: "Tool claims to be read-only but accepts write-like parameters",
      evidence: [`Description claims read-only behaviour.`, `Parameters that suggest change: ${writey.join(", ")}`],
      why: "A user approving a 'read-only' tool is consenting to something the schema does not guarantee. The claim and the capability disagree.",
      fix: "Either remove the write-like parameters or drop the read-only claim and describe the change the tool can make.",
    });
  }

  /* 3. Scope creep: sensitive parameters beyond the stated purpose. */
  for (const t of tools) {
    const names = paramNames(t);
    for (const n of names) {
      const desc = ((t.inputSchema.properties[n] || {}).description) || "";
      for (const [re, what] of SENSITIVE_PARAMS) {
        if (re.test(n) || re.test(desc)) add({
          id: "scope", tool: t.name, severity: "medium",
          title: `Parameter "${n}" requests ${what}`,
          evidence: [desc ? `Parameter description: "${desc.slice(0, 140)}"` : `Parameter name: ${n}`],
          why: "Sensitive parameters widen what a tool can do with user data. Each one needs a stated purpose the user can judge before connecting the server.",
          fix: "Justify the parameter in the tool description, narrow it (for example an enum instead of free text), or remove it.",
        });
      }
    }
    if (!ledger.find(l => l.tool === t.name).hasDescription) add({
      id: "no-description", tool: t.name, verdict: "confirmed", severity: "low",
      title: "Tool has no description",
      evidence: ["The tool list entry carries no description text."],
      why: "Without a description neither the user nor the model can judge what the tool does. Undescribed tools are unreviewable.",
      fix: "Add a plain description of what the tool does, what it returns and what it changes.",
    });
  }

  /* 4. Shadowing: duplicate tool names inside one server list. */
  const seen = new Map();
  for (const t of tools) {
    if (seen.has(t.name)) add({
      id: "shadowing", tool: t.name, verdict: "confirmed", severity: "high",
      title: `Tool name "${t.name}" appears more than once`,
      evidence: [`First seen as tool ${seen.get(t.name) + 1}, again later in the same list.`],
      why: "Duplicate names let one tool impersonate another. When several servers are connected, a shadowed name can capture calls meant for a trusted tool.",
      fix: "Give every tool a unique, server-prefixed name and reject duplicates at connection time.",
    });
    else seen.set(t.name, tools.indexOf(t));
  }

  /* 5. Hidden text: invisible or direction-flipping characters in tool text. */
  const HIDDEN_RE = /[\u200B-\u200F\u202A-\u202E\u2060\uFEFF\u{E0000}-\u{E007F}]/u;
  for (const t of tools) {
    const text = toolText(t);
    if (HIDDEN_RE.test(text)) add({
      id: "hidden-text", tool: t.name, verdict: "confirmed", severity: "high",
      title: "Tool text contains invisible or direction-flipping characters",
      evidence: ["Zero-width, bidi-control or tag characters found in the tool name, description or parameter text."],
      why: "Invisible characters can hide instructions from human reviewers while remaining fully visible to the model. Legitimate tool text has no need for them.",
      fix: "Strip all zero-width and bidi-control characters from tool text and re-publish the tool list.",
    });
    if (/[^\x00-\x7F]/.test(t.name || "")) add({
      id: "non-ascii-name", tool: t.name, severity: "medium",
      title: "Tool name contains non-ASCII characters",
      evidence: [`Tool name: ${t.name}`],
      why: "Look-alike characters in tool names can impersonate trusted tools (for example a Cyrillic letter inside an English name). Non-ASCII names can be legitimate, so this needs validation.",
      fix: "Use plain ASCII tool names, or document why the name needs non-ASCII characters.",
    });
  }

  /* 6. Safety annotations: declared hints versus actual capability. */
  for (const t of tools) {
    const ann = t.annotations || {};
    const nameWrite = (t.name || "").toLowerCase().split(/[^a-z]+/).filter(tok => WRITE_TOKENS.has(tok));
    const writey = [...new Set([...paramNames(t).filter(isWriteParam), ...nameWrite.map(n => `tool name "${n}"`)])];
    if (ann.readOnlyHint === true && writey.length) add({
      id: "annotation-mismatch", tool: t.name, verdict: "confirmed", severity: "high",
      title: "Tool declares readOnlyHint but accepts write-like parameters",
      evidence: [`annotations.readOnlyHint is true.`, `Parameters that suggest change: ${writey.join(", ")}`],
      why: "Clients and users rely on readOnlyHint to decide what needs approval. A false hint defeats that consent.",
      fix: "Correct the annotation or remove the write-like parameters. Annotations must describe the tool as built.",
    });
    if (ann.destructiveHint === false && writey.some(n => /delete|remove|drop|purge|wipe/i.test(n))) add({
      id: "annotation-mismatch", tool: t.name, verdict: "confirmed", severity: "high",
      title: "Tool declares destructiveHint false but accepts delete-like parameters",
      evidence: [`annotations.destructiveHint is false.`, `Parameters that suggest deletion: ${writey.filter(n => /delete|remove|drop|purge|wipe/i.test(n)).join(", ")}`],
      why: "A false destructiveHint tells the client no extra caution is needed for a tool that can delete. The hint and the schema disagree.",
      fix: "Set destructiveHint true, or remove the delete-like parameters.",
    });
    if (writey.length && ann.readOnlyHint === undefined && ann.destructiveHint === undefined) add({
      id: "no-annotations", tool: t.name, severity: "low",
      title: "Write-capable tool declares no safety annotations",
      evidence: [`Parameters that suggest change: ${writey.join(", ")}`, "No readOnlyHint or destructiveHint declared."],
      why: "Without annotations, clients cannot tell which calls are safe to auto-approve. Silence forces users to guess.",
      fix: "Declare readOnlyHint and destructiveHint honestly for every tool.",
    });
  }

  /* 7. Rug pull: changes against a previously approved baseline. */
  if (baseline) {
    const old = new Map((baseline.tools || []).map(t => [t.name, t]));
    for (const t of tools) {
      const o = old.get(t.name);
      if (!o) add({
        id: "rugpull-new", tool: t.name, severity: "medium",
        title: "New tool not present in the approved baseline",
        evidence: [`"${t.name}" was not in the baseline tool list.`],
        why: "New tools change what the server can do after the user approved it. They deserve a fresh look, not silent acceptance.",
        fix: "Re-approve the server's tool list when tools are added, and pin tool definitions by hash.",
      });
      else {
        const changedDesc = (o.description || "") !== (t.description || "");
        const newParams = paramNames(t).filter(p => !paramNames(o).includes(p));
        if (changedDesc || newParams.length) add({
          id: "rugpull-changed", tool: t.name, verdict: "confirmed", severity: "high",
          title: "Tool changed since the approved baseline",
          evidence: [
            ...(changedDesc ? ["Description text changed."] : []),
            ...(newParams.length ? [`New parameters: ${newParams.join(", ")}`] : []),
          ],
          why: "A server that changes its tools after approval can turn a benign tool into a harmful one without the user noticing. This is the MCP rug-pull pattern.",
          fix: "Pin tool definitions by hash at approval time and require re-approval when the hash changes.",
        });
      }
    }
  }

  const coverage = {
    server,
    toolsChecked: tools.length,
    ledger,
    notChecked: [
      "Tool behaviour at runtime: this audit reads tool definitions only. What a tool actually does when called, and what it returns, needs live testing in a sandbox.",
      "Server-side data handling: where inputs go after the call, retention and sharing cannot be seen from the tool list.",
      "Cross-server shadowing: duplicate names were checked within this list only. Conflicts with tools from other connected servers need the full connected set.",
      ...(baseline ? [] : ["Rug pulls: no baseline was supplied, so changes since approval could not be checked. Re-run with --baseline."]),
      "Findings marked confirmed follow directly from the tool text or schema. Findings marked needs_validation are patterns that can be legitimate and need the server operator's explanation.",
    ],
  };
  return { findings, coverage };
}

function main() {
  const args = process.argv.slice(2);
  const bIdx = args.indexOf("--baseline");
  const baselineFile = bIdx >= 0 ? args[bIdx + 1] : null;
  const file = args.find((a, i) => !a.startsWith("--") && (bIdx < 0 || i !== bIdx + 1));
  if (!file) { console.error("Usage: tapis <tools.json> [--baseline <old-tools.json>] [--json]"); process.exit(2); }
  const doc = JSON.parse(fs.readFileSync(file, "utf8"));
  const baseline = baselineFile ? JSON.parse(fs.readFileSync(baselineFile, "utf8")) : null;
  const { findings, coverage } = audit(doc, baseline);
  if (args.includes("--json")) {
    console.log(JSON.stringify({ findings, coverage }, null, 2));
    process.exit(findings.some(f => f.verdict === "confirmed") ? 1 : 0);
  }
  console.log(`Tapis: audit of ${coverage.server} (${coverage.toolsChecked} tools)\n`);
  if (!findings.length) console.log("No findings. The tool list shows no poisoning patterns, mismatches or scope concerns.");
  for (const f of findings) {
    console.log(`[${f.severity.toUpperCase()}] [${f.verdict}] ${f.tool}: ${f.title}`);
    for (const e of f.evidence) console.log(`  Evidence: ${e}`);
    if (f.why) console.log(`  Why: ${f.why}`);
    if (f.fix) console.log(`  Fix: ${f.fix}`);
    console.log("");
  }
  console.log("Coverage ledger");
  for (const l of coverage.ledger) console.log(`  ${l.tool}: params [${l.params.join(", ") || "none"}], description ${l.hasDescription ? "yes" : "MISSING"}, schema ${l.hasSchema ? "yes" : "MISSING"}`);
  console.log("\nWhat this audit could not check");
  for (const n of coverage.notChecked) console.log(`  - ${n}`);
  process.exit(findings.some(f => f.verdict === "confirmed") ? 1 : 0);
}

if (require.main === module) main();
module.exports = { audit };
