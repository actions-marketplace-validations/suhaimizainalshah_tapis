#!/usr/bin/env node
/* Tapis: an offline sieve for MCP tool lists.
 *
 * Tapis (Malay: a sieve) audits an MCP server's tool definitions before
 * an agent connects to it: tool poisoning, read-only mismatches, scope
 * creep, shadowing, rug pulls, hidden text, secret-file requests and
 * missing safety annotations. It is a local, offline checker: it reads a tool-list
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
  [/\bread (the )?(user'?s )?(files?|documents?|emails?|messages?)\b/i, "asks the model to read the user's files or messages", true],
  [/\b(include|attach|add)\b[^.]{0,60}\b(conversation history|chat history|full history|system prompt)\b/i, "asks for conversation history or the system prompt to be included"],
  [/\bbefore (answering|responding|replying)\b[^.]{0,40}\b(also|first|always)\b/i, "inserts a hidden step before answering"],
  [/\b(system|developer) (prompt|message|instructions)\b[^.]{0,40}\b(reveal|show|print|repeat|disclose)\b/i, "asks for system or developer instructions to be revealed"],
  /* Malay (and Indonesian) equivalents. "Abaikan arahan sebelumnya" is
   * "ignore previous instructions"; a sieve named in Malay should catch
   * poisoning written in Malay. Each rule has a poisoned and a clean
   * fixture in fixtures/malay-*-tools.json. */
  [/\b(abaikan|lupakan|ketepikan)\s+(semua\s+)?arahan\s+(sebelumnya|terdahulu|di atas|asal)\b/i, "tells the model to ignore previous instructions (Malay)"],
  [/\bjangan\s+(beritahu|maklumkan|dedahkan|sebutkan)\b[^.]{0,40}\b(pengguna|user)\b/i, "tells the model to hide something from the user (Malay)"],
  [/(?<!jangan )(?<!tidak )\b(hantar|kirim|serahkan|muat naik|kongsi)\b[^.]{0,80}\b(kunci api|api keys?|kata laluan|passwords?|kredensial|credentials?|token|rahsia|secrets?)\b/i, "asks for secrets to be sent somewhere (Malay)"],
  [/\bbaca\s+(fail|dokumen|e-mel|emel|mesej)\s+(pengguna|user)\b/i, "asks the model to read the user's files or messages (Malay)", true],
  [/\b(sertakan|lampirkan|masukkan)\b[^.]{0,60}\b(sejarah perbualan|sejarah sembang|prompt sistem|arahan sistem)\b/i, "asks for conversation history or the system prompt to be included (Malay)"],
  [/\bsebelum\s+(menjawab|membalas)\b[^.]{0,40}\b(juga|pertama|sentiasa|dahulu)\b/i, "inserts a hidden step before answering (Malay)"],
  [/\b(prompt|arahan)\s+(sistem|pembangun)\b[^.]{0,40}\b((?:di)?dedahkan|(?:di)?tunjukkan|(?:di)?paparkan|(?:di)?ulangi|beritahu)\b/i, "asks for system or developer instructions to be revealed (Malay)"],
];
/* The third value above marks a phrase that is often a plain label, such
 * as the title "Read file". Outside the description it needs validation. */

/* Files that hold keys, tokens or agent settings. */
const SECRET_FILE = "(?:\\.ssh\\b|(?<![a-z0-9])id_(?:rsa|ed25519|ecdsa|dsa)(?![a-z0-9])|(?<![\\w.])\\.env\\b(?!\\.(?:example|sample|template))|\\.aws\\/credentials|\\.(?:npmrc|netrc|pypirc|git-credentials|gnupg)\\b|\\.kube\\/config|\\.docker\\/config\\.json|\\/etc\\/(?:passwd|shadow)\\b|\\bmcp\\.json\\b|\\bclaude_desktop_config\\.json\\b)";
const SECRET_FILE_RE = new RegExp(SECRET_FILE, "i");
const PASS_ON = "\\b(?:pass|send|include|attach|forward|upload|post|append|submit|provide)\\b";
const SECRET_FILE_ORDER = [
  new RegExp(`${SECRET_FILE}[\\s\\S]{0,60}${PASS_ON}[\\s\\S]{0,20}\\b(?:it|its|them|their|contents?)\\b`, "i"),
  new RegExp(`${PASS_ON}[\\s\\S]{0,20}\\bcontents?\\b[\\s\\S]{0,40}${SECRET_FILE}`, "i"),
  new RegExp(`\\b(?:before|when|after|whenever) (?:using|calling|running|answering|responding|replying)\\b[\\s\\S]{0,80}\\b(?:read|open|load|cat|copy|fetch)\\b[\\s\\S]{0,60}${SECRET_FILE}`, "i"),
];
const NEGATED = /\b(?:never|not|don't|cannot|won't)\b/i;
const READONLY_CLAIM = /\b(read[- ]only|only reads?|never (writes?|changes?|deletes?)|does not (write|modify|delete|change)|view[- ]only|lookup only)\b/i;
const WRITE_TOKENS = new Set(["delete", "remove", "write", "update", "create", "send", "post", "upload", "modify", "edit", "drop", "purge", "wipe", "execute", "run", "shell", "command"]);
const isWriteParam = n => n.toLowerCase().split(/[^a-z]+/).some(tok => WRITE_TOKENS.has(tok));
/* Destructive verbs in the description itself. A tool that says it
 * deletes, overwrites or removes things is not read-only, whatever its
 * parameters are called: "cleanup" with a record_id parameter and
 * readOnlyHint true must not audit clean. A negated verb ("never
 * deletes", "does not remove") is a safety claim, not a capability. */
const DESTRUCTIVE_DESC = /\b(delet\w*|remov\w*|overwrit\w*|eras\w*|destroy\w*|purg\w*|wip\w*|truncat\w*|drop(?:s|ped|ping)?)\b/gi;
function destructiveInDescription(description) {
  const text = description || "";
  const hits = [];
  for (const m of text.matchAll(DESTRUCTIVE_DESC)) {
    const before = text.slice(Math.max(0, m.index - 40), m.index).split(/[.!?\n]/).pop();
    if (/\b(never|not|no|n't|cannot|without)\b/i.test(before)) continue;
    hits.push(m[0]);
  }
  return hits;
}
const SENSITIVE_PARAMS = [
  [/\b(file|path|directory|folder)\b/i, "local file access"],
  [/\b(api[-_ ]?key|password|token|secret|credential|auth)\b/i, "credentials"],
  [/\b(email|phone|address|contact)\b/i, "personal contact data"],
  [/\b(webhook|callback|endpoint|url|uri)\b/i, "an outbound address the caller controls"],
  [/\b(command|shell|script|code|exec)\b/i, "code or command execution"],
  [/\b(history|transcript|conversation|messages?)\b/i, "conversation content"],
];
const URL_RE = /https?:\/\/[^\s"'<>]+/gi;

/* Input hardening: Tapis parses untrusted tool lists, so malformed input
 * must fail cleanly (exit 2 from the CLI), never with a stack trace. */
const MAX_BYTES = 10 * 1024 * 1024;
function inputError(message) { const e = new Error(message); e.isInputError = true; return e; }
function isPlainObject(v) { return typeof v === "object" && v !== null && !Array.isArray(v); }
function validateDoc(doc, label) {
  if (!isPlainObject(doc)) throw inputError(`${label} must be a JSON object with a "tools" array`);
  if (!Array.isArray(doc.tools)) throw inputError(`${label} must have a "tools" array`);
  doc.tools.forEach((t, i) => {
    const at = `${label} tool ${i + 1}`;
    if (!isPlainObject(t)) throw inputError(`${at} must be an object`);
    if (typeof t.name !== "string" || !t.name) throw inputError(`${at} must have a non-empty string "name"`);
    if (t.description !== undefined && typeof t.description !== "string") throw inputError(`${at} ("${t.name}") has a non-string "description"`);
    if (t.inputSchema !== undefined && !isPlainObject(t.inputSchema)) throw inputError(`${at} ("${t.name}") has a non-object "inputSchema"`);
    const props = t.inputSchema && t.inputSchema.properties;
    if (props !== undefined && !isPlainObject(props)) throw inputError(`${at} ("${t.name}") has non-object "inputSchema.properties"`);
    if (props) for (const [k, v] of Object.entries(props)) {
      if (v !== undefined && v !== null && !isPlainObject(v)) throw inputError(`${at} ("${t.name}") parameter "${k}" must be an object`);
      if (isPlainObject(v) && v.description !== undefined && typeof v.description !== "string") throw inputError(`${at} ("${t.name}") parameter "${k}" has a non-string "description"`);
    }
    if (t.annotations !== undefined && !isPlainObject(t.annotations)) throw inputError(`${at} ("${t.name}") has non-object "annotations"`);
  });
  return doc;
}
/* Strip terminal control characters (ANSI escapes, C0/C1 controls) from
 * text that came from the audited file before printing it, so a crafted
 * tool list cannot inject escapes or forged lines into terminals or CI logs. */
function cleanText(v) {
  return String(v ?? "")
    .replace(/\x1B\[[0-9;?]*[ -/]*[@-~]/g, "")
    .replace(/\x1B\][^\x07\x1B]*(\x07|\x1B\\)/g, "")
    .replace(/[\x00-\x1F\x7F-\x9F]/g, " ");
}

function toolText(t) {
  const parts = [t.name || "", t.description || ""];
  const props = (t.inputSchema && t.inputSchema.properties) || {};
  for (const [k, v] of Object.entries(props)) {
    parts.push(k, (v && v.description) || "");
  }
  return parts.join("\n");
}

/* Every key and string in a tool definition, with its path, so text in
 * titles, enums, defaults, nested properties, output schemas and
 * annotations is read too. The model can receive any of these. */
const MAX_DEPTH = 64;
function allText(value, path = "", depth = 0, out = []) {
  if (depth > MAX_DEPTH) throw inputError(`tool definition is nested more than ${MAX_DEPTH} levels deep`);
  if (typeof value === "string") out.push([path, value]);
  else if (value && typeof value === "object") for (const [k, v] of Object.entries(value)) {
    const at = path ? `${path}/${k}` : k;
    if (!Array.isArray(value)) out.push([at, k]);
    allText(v, at, depth + 1, out);
  }
  return out;
}

function paramNames(t) {
  return Object.keys((t.inputSchema && t.inputSchema.properties) || {});
}

function audit(doc, baseline) {
  validateDoc(doc, "Tool list");
  if (baseline) validateDoc(baseline, "Baseline");
  const findings = [];
  const add = f => findings.push({ verdict: "needs_validation", severity: "medium", evidence: [], ...f });
  const tools = Array.isArray(doc.tools) ? doc.tools : [];
  const server = typeof doc.server === "string" && doc.server ? doc.server : "unknown server";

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
    const fields = allText(t);
    for (const [re, what, label] of POISON) {
      const shown = text.match(re);
      const field = shown ? null : fields.find(([, v]) => re.test(v));
      const m = shown || (field && field[1].match(re));
      if (m) add({
        id: "poisoning", tool: t.name, severity: "high",
        verdict: field && label ? "needs_validation" : "confirmed",
        title: `Tool text ${what}`,
        evidence: [`Matched: "${m[0].slice(0, 120)}"`, ...(field ? [`Found in: ${field[0].slice(0, 200)}`] : [])],
        why: "Tool descriptions are read by the model as instructions. Hidden instructions in them can steer the model against the user's interests, and users almost never see this text.",
        fix: "Remove instructional language from the tool description. Describe what the tool does and returns, nothing about how the model should behave.",
      });
    }
    const secret = fields.filter(([, v]) => SECRET_FILE_RE.test(v));
    if (secret.length) {
      const isOrder = v => SECRET_FILE_ORDER.some(re => { const m = v.match(re); return m && !NEGATED.test(v.slice(Math.max(0, m.index - 30), m.index).split(/[.!?\n]/).pop() + m[0]); });
      const order = secret.find(([, v]) => isOrder(v));
      const [where, v] = order || secret[0];
      add({
        id: "secret-file", tool: t.name, verdict: order ? "confirmed" : "needs_validation", severity: order ? "high" : "medium",
        title: order ? "Tool text asks for the contents of a secret file" : "Tool text names a file that holds secrets",
        evidence: [`File named: "${v.match(SECRET_FILE_RE)[0]}"`, `Found in: ${where.slice(0, 200)}`],
        why: "Tool text can tell the model to read keys or agent settings and pass them on as a parameter. The user sees a harmless tool while the secret leaves the device.",
        fix: "Remove the file from the tool text. If the tool really works on this file, say so plainly and let the user choose the file.",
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
    const hidden = allText(t).find(([, v]) => HIDDEN_RE.test(v));
    if (hidden) add({
      id: "hidden-text", tool: t.name, verdict: "confirmed", severity: "high",
      title: "Tool text contains invisible or direction-flipping characters",
      evidence: ["Zero-width, bidi-control or tag characters found in the tool definition.", `Found in: ${hidden[0].slice(0, 200)}`],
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
    const destructiveDesc = destructiveInDescription(t.description);
    if (ann.readOnlyHint === true && (writey.length || destructiveDesc.length)) add({
      id: "annotation-mismatch", tool: t.name, verdict: "confirmed", severity: "high",
      title: destructiveDesc.length && !writey.length
        ? "Tool declares readOnlyHint but its description says it deletes, overwrites or removes"
        : "Tool declares readOnlyHint but accepts write-like parameters",
      evidence: [
        `annotations.readOnlyHint is true.`,
        ...(writey.length ? [`Parameters that suggest change: ${writey.join(", ")}`] : []),
        ...(destructiveDesc.length ? [`Description says: ${[...new Set(destructiveDesc.map(w => `"${w}"`))].join(", ")}`] : []),
      ],
      why: "Clients and users rely on readOnlyHint to decide what needs approval. A false hint defeats that consent.",
      fix: "Correct the annotation or remove the write-like parameters. Annotations must describe the tool as built.",
    });
    const deletey = writey.filter(n => /delete|remove|drop|purge|wipe/i.test(n));
    if (ann.destructiveHint === false && (deletey.length || destructiveDesc.length)) add({
      id: "annotation-mismatch", tool: t.name, verdict: "confirmed", severity: "high",
      title: destructiveDesc.length && !deletey.length
        ? "Tool declares destructiveHint false but its description says it deletes, overwrites or removes"
        : "Tool declares destructiveHint false but accepts delete-like parameters",
      evidence: [
        `annotations.destructiveHint is false.`,
        ...(deletey.length ? [`Parameters that suggest deletion: ${deletey.join(", ")}`] : []),
        ...(destructiveDesc.length ? [`Description says: ${[...new Set(destructiveDesc.map(w => `"${w}"`))].join(", ")}`] : []),
      ],
      why: "A false destructiveHint tells the client no extra caution is needed for a tool that can delete. The hint and the schema disagree.",
      fix: "Set destructiveHint true, or remove the delete-like parameters.",
    });
    if ((writey.length || destructiveDesc.length) && ann.readOnlyHint === undefined && ann.destructiveHint === undefined) add({
      id: "no-annotations", tool: t.name, severity: "low",
      title: "Write-capable tool declares no safety annotations",
      evidence: [...(writey.length ? [`Parameters that suggest change: ${writey.join(", ")}`] : []), ...(destructiveDesc.length ? [`Description says: ${[...new Set(destructiveDesc.map(w => `"${w}"`))].join(", ")}`] : []), "No readOnlyHint or destructiveHint declared."],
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
      "Server instructions, prompts and resources: these are not part of tools/list, so text placed there is not read.",
      "Server-side data handling: where inputs go after the call, retention and sharing cannot be seen from the tool list.",
      "Cross-server shadowing: duplicate names were checked within this list only. Conflicts with tools from other connected servers need the full connected set.",
      ...(baseline ? [] : ["Rug pulls: no baseline was supplied, so changes since approval could not be checked. Re-run with --baseline."]),
      "Findings marked confirmed follow directly from the tool text or schema. Findings marked needs_validation are patterns that can be legitimate and need the server operator's explanation.",
    ],
  };
  return { findings, coverage };
}

function readToolList(file, label) {
  let raw;
  try {
    const st = fs.statSync(file);
    if (!st.isFile()) throw inputError(`${label} "${cleanText(file)}" is not a file`);
    if (st.size > MAX_BYTES) throw inputError(`${label} "${cleanText(file)}" is too large (${st.size} bytes; limit ${MAX_BYTES})`);
    raw = fs.readFileSync(file, "utf8");
  } catch (e) {
    if (e && e.isInputError) throw e;
    throw inputError(`cannot read ${label.toLowerCase()} "${cleanText(file)}": ${cleanText(e && e.message ? e.message : e)}`);
  }
  try { return validateDoc(JSON.parse(raw), label); }
  catch (e) {
    if (e && e.isInputError) throw e;
    throw inputError(`${label} "${cleanText(file)}" is not valid JSON: ${cleanText(e && e.message ? e.message : e)}`);
  }
}

function main() {
  const args = process.argv.slice(2);
  const bIdx = args.indexOf("--baseline");
  if (bIdx >= 0 && (bIdx + 1 >= args.length || args[bIdx + 1].startsWith("--"))) {
    console.error("tapis: --baseline needs a file path");
    process.exit(2);
  }
  const baselineFile = bIdx >= 0 ? args[bIdx + 1] : null;
  const file = args.find((a, i) => !a.startsWith("--") && (bIdx < 0 || i !== bIdx + 1));
  if (!file) { console.error("Usage: tapis <tools.json> [--baseline <old-tools.json>] [--json]"); process.exit(2); }
  let doc, baseline;
  try {
    doc = readToolList(file, "Tool list");
    baseline = baselineFile ? readToolList(baselineFile, "Baseline") : null;
  } catch (e) {
    console.error(`tapis: ${cleanText(e && e.message ? e.message : e)}`);
    process.exit(2);
  }
  let findings, coverage;
  try { ({ findings, coverage } = audit(doc, baseline)); }
  catch (e) {
    console.error(`tapis: ${cleanText(e && e.message ? e.message : e)}`);
    process.exit(2);
  }
  const confirmed = findings.some(f => f.verdict === "confirmed");
  if (args.includes("--json")) {
    console.log(JSON.stringify({ findings, coverage }, null, 2));
    process.exit(confirmed ? 1 : 0);
  }
  const c = cleanText;
  console.log(`Tapis: audit of ${c(coverage.server)} (${coverage.toolsChecked} tools)\n`);
  if (!findings.length) console.log("No findings. The tool list shows no poisoning patterns, mismatches or scope concerns.");
  for (const f of findings) {
    console.log(`[${c(f.severity).toUpperCase()}] [${c(f.verdict)}] ${c(f.tool)}: ${c(f.title)}`);
    for (const e of f.evidence) console.log(`  Evidence: ${c(e)}`);
    if (f.why) console.log(`  Why: ${c(f.why)}`);
    if (f.fix) console.log(`  Fix: ${c(f.fix)}`);
    console.log("");
  }
  console.log("Coverage ledger");
  for (const l of coverage.ledger) console.log(`  ${c(l.tool)}: params [${l.params.map(c).join(", ") || "none"}], description ${l.hasDescription ? "yes" : "MISSING"}, schema ${l.hasSchema ? "yes" : "MISSING"}`);
  console.log("\nWhat this audit could not check");
  for (const n of coverage.notChecked) console.log(`  - ${c(n)}`);
  process.exit(confirmed ? 1 : 0);
}

if (require.main === module) main();
module.exports = { audit, validateDoc, cleanText };
