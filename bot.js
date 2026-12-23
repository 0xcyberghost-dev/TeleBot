import "dotenv/config";
import dns from "node:dns/promises";
import fs from "node:fs/promises";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";

const {
  TELEGRAM_BOT_TOKEN,
  ALLOWED_USER_ID,
  GROQ_API_KEY,
  GROQ_MODEL = "openai/gpt-oss-120b",
  DATABASE_URL,
  PORT = 3000,
} = process.env;

if (!TELEGRAM_BOT_TOKEN || !ALLOWED_USER_ID || !GROQ_API_KEY) {
  console.error("Missing TELEGRAM_BOT_TOKEN, ALLOWED_USER_ID, or GROQ_API_KEY in .env");
  process.exit(1);
}

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const KNOWLEDGE_DIR = path.join(__dirname, "knowledge");

const TG_API = `https://api.telegram.org/bot${TELEGRAM_BOT_TOKEN}`;
const GROQ_API = "https://api.groq.com/openai/v1/chat/completions";
const NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0";
const CISA_KEV_URL =
  "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

const MAX_SEEN_IDS = 1000;
const seenUpdateIds = new Set();
const seenMessageKeys = new Set();
const seenCallbackIds = new Set();
const pendingActions = new Map();

function markSeen(set, key) {
  if (!key) return false;
  if (set.has(key)) return true;
  set.add(key);
  if (set.size > MAX_SEEN_IDS) {
    const oldest = set.values().next().value;
    set.delete(oldest);
  }
  return false;
}

function storePendingAction(payload) {
  const token = `${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 7)}`;
  pendingActions.set(token, payload);
  if (pendingActions.size > 200) {
    const oldest = pendingActions.keys().next().value;
    pendingActions.delete(oldest);
  }
  return token;
}

const hasValidDbUrl =
  DATABASE_URL &&
  DATABASE_URL.trim() !== "" &&
  !DATABASE_URL.includes("@host");

const pool = hasValidDbUrl
  ? new pg.Pool({ connectionString: DATABASE_URL })
  : null;

function startHealthServer() {
  const server = http.createServer((req, res) => {
    res.writeHead(200, { "Content-Type": "text/plain; charset=utf-8" });
    res.end("OK");
  });

  server.listen(Number(PORT), "0.0.0.0", () => {
    console.log(`Health server listening on 0.0.0.0:${PORT}`);
  });
}

async function initDb() {
  if (!pool) return;
  await pool.query(`
    CREATE TABLE IF NOT EXISTS notes (
      id SERIAL PRIMARY KEY,
      tag TEXT NOT NULL DEFAULT 'dump',
      content TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS pinned_memories (
      id SERIAL PRIMARY KEY,
      content TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS targets (
      id SERIAL PRIMARY KEY,
      domain TEXT NOT NULL UNIQUE,
      stack_notes TEXT NOT NULL DEFAULT '',
      fp_notes TEXT NOT NULL DEFAULT '',
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS findings (
      id SERIAL PRIMARY KEY,
      target_id INTEGER REFERENCES targets(id) ON DELETE CASCADE,
      title TEXT NOT NULL,
      endpoint TEXT NOT NULL DEFAULT '',
      severity TEXT NOT NULL DEFAULT 'medium',
      status TEXT NOT NULL DEFAULT 'open',
      evidence TEXT NOT NULL DEFAULT '',
      remediation TEXT NOT NULL DEFAULT '',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS lessons (
      id SERIAL PRIMARY KEY,
      topic TEXT NOT NULL,
      mechanic TEXT NOT NULL,
      verification TEXT NOT NULL DEFAULT '',
      fix TEXT NOT NULL DEFAULT '',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);
  console.log("Database ready.");
}

async function saveNote(tag, content) {
  if (!pool) return;
  await pool.query("INSERT INTO notes (tag, content) VALUES ($1, $2)", [tag, content]);
}

async function getRecentNotes(limit = 8) {
  if (!pool) return [];
  const { rows } = await pool.query(
    "SELECT id, tag, content, created_at FROM notes ORDER BY created_at DESC LIMIT $1",
    [limit]
  );
  return rows.reverse();
}

async function pinMemory(content) {
  if (!pool) return null;
  const { rows } = await pool.query(
    "INSERT INTO pinned_memories (content) VALUES ($1) RETURNING id, content",
    [content]
  );
  return rows[0];
}

async function getPinnedMemories(limit = 25) {
  if (!pool) return [];
  const { rows } = await pool.query(
    "SELECT id, content FROM pinned_memories ORDER BY id ASC LIMIT $1",
    [limit]
  );
  return rows;
}

function cleanDomain(raw) {
  return String(raw || "")
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//i, "")
    .split("/")[0]
    .trim();
}

async function upsertTarget(rawInput) {
  if (!pool) return "No DATABASE_URL configured yet.";
  const parts = rawInput.split("|").map((p) => p.trim());
  const domain = cleanDomain(parts[0]);
  if (!domain) {
    return "Usage: /target <domain> | <stack_notes> | <fp_notes>";
  }
  const stackNotes = parts[1] || "";
  const fpNotes = parts[2] || "";

  const { rows } = await pool.query(
    `INSERT INTO targets (domain, stack_notes, fp_notes, updated_at)
     VALUES ($1, $2, $3, NOW())
     ON CONFLICT (domain) DO UPDATE
     SET stack_notes = CASE WHEN EXCLUDED.stack_notes <> '' THEN EXCLUDED.stack_notes ELSE targets.stack_notes END,
         fp_notes = CASE WHEN EXCLUDED.fp_notes <> '' THEN EXCLUDED.fp_notes ELSE targets.fp_notes END,
         updated_at = NOW()
     RETURNING id, domain, stack_notes, fp_notes`,
    [domain, stackNotes, fpNotes]
  );

  const t = rows[0];
  return [
    `TARGET SAVED (#${t.id}) — ${t.domain}`,
    "",
    `  • Stack: ${t.stack_notes || "none"}`,
    `  • False Positives: ${t.fp_notes || "none"}`,
  ].join("\n");
}

async function listTargets() {
  if (!pool) return "No DATABASE_URL configured yet.";
  const { rows } = await pool.query(
    "SELECT id, domain, stack_notes, fp_notes FROM targets ORDER BY updated_at DESC LIMIT 15"
  );
  if (!rows.length) return "No targets saved yet. Use /target <domain> | <stack> | <fp_notes>";

  return [
    "SAVED TARGETS",
    "",
    ...rows.map((t) =>
      [
        `• #${t.id} ${t.domain}`,
        `  Stack: ${t.stack_notes || "none"}`,
        `  FP Notes: ${t.fp_notes || "none"}`,
      ].join("\n")
    ),
  ].join("\n\n");
}

async function addFinding(rawInput) {
  if (!pool) return "No DATABASE_URL configured yet.";
  const parts = rawInput.split("|").map((p) => p.trim());
  const domain = cleanDomain(parts[0]);
  const severity = (parts[1] || "medium").toLowerCase();
  const title = parts[2] || "";
  const endpointAndEvidence = parts[3] || "";
  const remediation = parts[4] || "";

  if (!domain || !title) {
    return "Usage: /finding <domain> | <severity> | <title> | <endpoint/evidence> | <remediation>";
  }

  const targetRes = await pool.query(
    `INSERT INTO targets (domain, updated_at)
     VALUES ($1, NOW())
     ON CONFLICT (domain) DO UPDATE SET updated_at = NOW()
     RETURNING id, domain`,
    [domain]
  );
  const target = targetRes.rows[0];

  const [endpointPart, ...evidenceRest] = endpointAndEvidence.split("::");
  const endpoint = evidenceRest.length ? endpointPart.trim() : endpointAndEvidence;
  const evidence = evidenceRest.length ? evidenceRest.join("::").trim() : endpointAndEvidence;

  const { rows } = await pool.query(
    `INSERT INTO findings (target_id, title, endpoint, severity, status, evidence, remediation)
     VALUES ($1, $2, $3, $4, 'open', $5, $6)
     RETURNING id, title, endpoint, severity, status`,
    [target.id, title, endpoint, severity, evidence, remediation]
  );

  const f = rows[0];
  return [
    `FINDING LOGGED (#${f.id}) — ${target.domain}`,
    "",
    `  • Severity: ${f.severity} | Status: ${f.status}`,
    `  • Title: ${f.title}`,
    `  • Target/Evidence: ${f.endpoint || "none"}`,
  ].join("\n");
}

async function listFindings(filterDomain = "") {
  if (!pool) return "No DATABASE_URL configured yet.";
  const domain = cleanDomain(filterDomain);

  const query = domain
    ? `SELECT f.id, t.domain, f.title, f.endpoint, f.severity, f.status, f.remediation
       FROM findings f
       JOIN targets t ON t.id = f.target_id
       WHERE t.domain = $1
       ORDER BY f.id DESC LIMIT 15`
    : `SELECT f.id, t.domain, f.title, f.endpoint, f.severity, f.status, f.remediation
       FROM findings f
       LEFT JOIN targets t ON t.id = f.target_id
       ORDER BY f.id DESC LIMIT 15`;

  const { rows } = domain ? await pool.query(query, [domain]) : await pool.query(query);
  if (!rows.length) {
    return domain ? `No findings logged for ${domain}.` : "No findings logged yet.";
  }

  return [
    domain ? `FINDINGS — ${domain}` : "RECENT FINDINGS",
    "",
    ...rows.map((f) =>
      [
        `• #${f.id} [${f.severity.toUpperCase()} | ${f.status}] ${f.title}`,
        `  Host: ${f.domain || "unassigned"} | Ref: ${f.endpoint || "none"}`,
        f.remediation ? `  Fix: ${f.remediation}` : null,
      ]
        .filter(Boolean)
        .join("\n")
    ),
  ].join("\n\n");
}

async function addLesson(rawInput) {
  if (!pool) return "No DATABASE_URL configured yet.";
  const parts = rawInput.split("|").map((p) => p.trim());
  const topic = parts[0] || "";
  const mechanic = parts[1] || "";
  const verification = parts[2] || "";
  const fix = parts[3] || "";

  if (!topic || !mechanic) {
    return "Usage: /lesson <topic> | <mechanic> | <verification> | <fix>";
  }

  const { rows } = await pool.query(
    `INSERT INTO lessons (topic, mechanic, verification, fix)
     VALUES ($1, $2, $3, $4)
     RETURNING id, topic, mechanic, verification, fix`,
    [topic, mechanic, verification, fix]
  );

  const l = rows[0];
  return [
    `LESSON SAVED (#${l.id}) — ${l.topic}`,
    "",
    `  • Mechanic: ${l.mechanic}`,
    l.verification ? `  • Verify: ${l.verification}` : null,
    l.fix ? `  • Fix: ${l.fix}` : null,
  ]
    .filter(Boolean)
    .join("\n");
}

async function listLessons(filterTopic = "") {
  if (!pool) return "No DATABASE_URL configured yet.";
  const q = filterTopic.trim().toLowerCase();

  const { rows } = q
    ? await pool.query(
        `SELECT id, topic, mechanic, verification, fix
         FROM lessons
         WHERE LOWER(topic) LIKE $1 OR LOWER(mechanic) LIKE $1
         ORDER BY id DESC LIMIT 15`,
        [`%${q}%`]
      )
    : await pool.query(
        "SELECT id, topic, mechanic, verification, fix FROM lessons ORDER BY id DESC LIMIT 15"
      );

  if (!rows.length) {
    return q ? `No lessons matching "${filterTopic.trim()}".` : "No lessons saved yet.";
  }

  return [
    q ? `LESSONS — ${filterTopic.trim()}` : "SAVED LESSONS",
    "",
    ...rows.map((l) =>
      [
        `• #${l.id} ${l.topic}`,
        `  Mechanic: ${l.mechanic}`,
        l.verification ? `  Verify: ${l.verification}` : null,
        l.fix ? `  Fix: ${l.fix}` : null,
      ]
        .filter(Boolean)
        .join("\n")
    ),
  ].join("\n\n");
}

async function loadKnowledgeFiles() {
  try {
    const entries = await fs.readdir(KNOWLEDGE_DIR, { withFileTypes: true });
    const mdFiles = entries
      .filter((e) => e.isFile() && e.name.toLowerCase().endsWith(".md"))
      .sort((a, b) => a.name.localeCompare(b.name));

    if (!mdFiles.length) return "";

    const sections = await Promise.all(
      mdFiles.map(async (file) => {
        const raw = await fs.readFile(path.join(KNOWLEDGE_DIR, file.name), "utf8");
        const trimmed = raw.trim();
        return trimmed ? `### ${file.name}\n${trimmed}` : "";
      })
    );

    return sections.filter(Boolean).join("\n\n");
  } catch (err) {
    if (err.code !== "ENOENT") {
      console.error("Failed reading knowledge folder:", err.message);
    }
    return "";
  }
}

async function fetchWithTimeout(url, timeoutMs = 9000) {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { signal: controller.signal });
  } finally {
    clearTimeout(timeout);
  }
}

async function checkHeaders(input) {
  const cleaned = input.trim();
  const target = /^https?:\/\//i.test(cleaned) ? cleaned : `https://${cleaned}`;
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 8000);

  try {
    const res = await fetch(target, {
      method: "GET",
      redirect: "manual",
      signal: controller.signal,
    });

    const keys = [
      "server",
      "content-security-policy",
      "strict-transport-security",
      "x-frame-options",
      "x-content-type-options",
      "referrer-policy",
      "access-control-allow-origin",
      "location",
    ];

    const found = keys
      .map((k) => {
        const val = res.headers.get(k);
        return val ? `  • ${k}: ${val}` : null;
      })
      .filter(Boolean);

    const report = [
      `HEADERS REPORT — ${target}`,
      "",
      `Status: ${res.status}`,
      "",
      "Headers Found:",
      found.length ? found.join("\n") : "  • none from checked list",
    ].join("\n");

    const host = cleanDomain(target);
    const triageToken = storePendingAction({ mode: "triage", input: report });
    const curlToken = storePendingAction({
      mode: "curl",
      input: `inspect response headers, redirect behavior, and CORS preflight on ${target}`,
    });

    const replyMarkup = {
      inline_keyboard: [
        [
          { text: "Triage Headers", callback_data: `act:${triageToken}` },
          { text: "Check DNS", callback_data: `dns:${host}` },
        ],
        [{ text: "Curl Checks", callback_data: `act:${curlToken}` }],
      ],
    };

    return { text: report, replyMarkup };
  } catch (err) {
    return { text: `Header check failed: ${err.message}`, replyMarkup: null };
  } finally {
    clearTimeout(timeout);
  }
}

async function checkDns(domain) {
  const host = cleanDomain(domain);
  if (!host) return { text: "Usage: /dns <domain>", replyMarkup: null };

  const safe = async (fn) => {
    try {
      return await fn();
    } catch {
      return [];
    }
  };

  const [a, cname, mx, txt] = await Promise.all([
    safe(() => dns.resolve4(host)),
    safe(() => dns.resolveCname(host)),
    safe(() => dns.resolveMx(host)),
    safe(() => dns.resolveTxt(host)),
  ]);

  const mxFormatted = mx.length
    ? mx
        .sort((x, y) => x.priority - y.priority)
        .map((r) => `  • ${r.exchange} (priority ${r.priority})`)
        .join("\n")
    : "  • none";

  const txtFormatted = txt.length
    ? txt.map((t) => `  • ${t.join("")}`).join("\n")
    : "  • none";

  const report = [
    `DNS REPORT — ${host}`,
    "",
    "A Records:",
    `  • ${a.length ? a.join(", ") : "none"}`,
    "",
    "CNAME:",
    `  • ${cname.length ? cname.join(", ") : "none"}`,
    "",
    "MX Records:",
    mxFormatted,
    "",
    "TXT Records:",
    txtFormatted,
  ].join("\n");

  const reconToken = storePendingAction({ mode: "recon", input: report });
  const replyMarkup = {
    inline_keyboard: [
      [
        { text: "Recon Plan", callback_data: `act:${reconToken}` },
        { text: "Check Headers", callback_data: `hdr:${host}` },
      ],
      [{ text: "Save Target", callback_data: `save_t:${host}` }],
    ],
  };

  return { text: report, replyMarkup };
}

async function lookupKevIds(cveIds) {
  if (!cveIds.length) return new Set();
  try {
    const res = await fetchWithTimeout(CISA_KEV_URL, 8000);
    if (!res.ok) return new Set();
    const data = await res.json();
    const wanted = new Set(cveIds.map((id) => id.toUpperCase()));
    const matched = new Set();
    for (const item of data.vulnerabilities || []) {
      const id = String(item.cveID || "").toUpperCase();
      if (wanted.has(id)) matched.add(id);
    }
    return matched;
  } catch {
    return new Set();
  }
}

async function checkCve(rawQuery) {
  const q = rawQuery.trim();
  if (!q) {
    return "Usage: /cve <CVE-ID or keyword/product>\nExample: /cve CVE-2021-44228 or /cve express";
  }

  const isCveId = /^CVE-\d{4}-\d{4,}$/i.test(q);
  const url = isCveId
    ? `${NVD_API}?cveId=${encodeURIComponent(q.toUpperCase())}`
    : `${NVD_API}?keywordSearch=${encodeURIComponent(q)}&resultsPerPage=4`;

  try {
    const res = await fetchWithTimeout(url, 10000);
    if (!res.ok) {
      return `NVD lookup returned HTTP ${res.status}. Try again in a few seconds or pass a specific CVE ID.`;
    }

    const data = await res.json();
    const items = (data.vulnerabilities || []).slice(0, 4);
    if (!items.length) {
      return `No NVD entries found for "${q}".`;
    }

    const parsed = items.map((entry) => {
      const cve = entry.cve || {};
      const id = cve.id || "UNKNOWN";
      const descObj =
        (cve.descriptions || []).find((d) => d.lang === "en") ||
        (cve.descriptions || [])[0];
      const desc = (descObj?.value || "No description available.")
        .replace(/\s+/g, " ")
        .trim();
      const shortDesc = desc.length > 220 ? `${desc.slice(0, 217)}...` : desc;

      const v31 = cve.metrics?.cvssMetricV31?.[0]?.cvssData;
      const v30 = cve.metrics?.cvssMetricV30?.[0]?.cvssData;
      const score = v31?.baseScore ?? v30?.baseScore ?? null;
      const severity = v31?.baseSeverity ?? v30?.baseSeverity ?? "N/A";
      const scoreText = score !== null ? `${score} (${severity})` : severity;

      return { id, scoreText, shortDesc };
    });

    const kevSet = await lookupKevIds(parsed.map((p) => p.id));

    const blocks = parsed.map((p) => {
      const kevTag = kevSet.has(p.id.toUpperCase()) ? " [CISA KEV: YES]" : "";
      return [
        `• ${p.id}${kevTag} — CVSS: ${p.scoreText}`,
        `  ${p.shortDesc}`,
      ].join("\n");
    });

    return [
      `CVE LOOKUP — ${q}`,
      "",
      blocks.join("\n\n"),
    ].join("\n");
  } catch (err) {
    return `CVE lookup failed: ${err.message}`;
  }
}

function getWordlistRecommendation(rawGoal) {
  const goal = rawGoal.trim().toLowerCase();
  if (!goal) {
    return [
      "WORDLIST GUIDE",
      "",
      "Usage: /wordlist <goal or stack>",
      "Examples: /wordlist quick web, /wordlist api params, /wordlist target js",
      "",
      "RECOMMENDED LISTS",
      "  • Quick baseline: SecLists Discovery/Web-Content/common.txt",
      "  • Deeper dirs & files: SecLists Discovery/Web-Content/raft-large-directories.txt & raft-large-files.txt",
      "  • Query & JSON params: SecLists Discovery/Web-Content/burp-parameter-names.txt",
      "",
      "STARTER FUZZ COMMAND",
      "",
      "```bash",
      "ffuf -w /usr/share/seclists/Discovery/Web-Content/common.txt -u https://TARGET/FUZZ -mc 200,204,301,302,307,401,403",
      "```",
    ].join("\n");
  }

  const lines = [`WORDLIST STRATEGY — ${rawGoal.trim()}`, ""];

  if (goal.includes("param") || goal.includes("query") || goal.includes("idor") || goal.includes("api")) {
    lines.push("RECOMMENDED LISTS");
    lines.push("  • Query & body keys: SecLists Discovery/Web-Content/burp-parameter-names.txt");
    lines.push("  • API/auth route prefixes: SecLists Discovery/Web-Content/common.txt");
    lines.push("");
    lines.push("FUZZ COMMANDS");
    lines.push("");
    lines.push("```bash");
    lines.push("ffuf -w /usr/share/seclists/Discovery/Web-Content/burp-parameter-names.txt -u 'https://TARGET/api/item?FUZZ=test' -mc 200,301,302,400,401,403");
    lines.push("```");
    lines.push("");
    lines.push("```bash");
    lines.push("ffuf -w /usr/share/seclists/Discovery/Web-Content/common.txt -u https://TARGET/FUZZ -mc 200,201,204,301,302,401,403");
    lines.push("```");
    lines.push("");
    lines.push("TRIAGE TIP");
    lines.push("  • Test a bogus parameter name first, note its response size, and filter noise with -fs <size> or -fw <words>.");
  } else if (goal.includes("js") || goal.includes("target") || goal.includes("custom") || goal.includes("spa")) {
    lines.push("RECOMMENDED APPROACH");
    lines.push("  • Build a custom wordlist from routes, endpoints, and identifiers found in JS bundles and traffic first.");
    lines.push("  • Pair with SecLists Discovery/Web-Content/common.txt for standard config and auth paths.");
    lines.push("");
    lines.push("FUZZ COMMANDS");
    lines.push("");
    lines.push("```bash");
    lines.push("ffuf -w custom-target-routes.txt -u https://TARGET/FUZZ -mc 200,301,302,401,403");
    lines.push("```");
    lines.push("");
    lines.push("```bash");
    lines.push("ffuf -w /usr/share/seclists/Discovery/Web-Content/common.txt -u https://TARGET/FUZZ -mc 200,301,302,401,403 -fs 0");
    lines.push("```");
    lines.push("");
    lines.push("TRIAGE TIP");
    lines.push("  • Single-page apps often return 200 on index.html for unknown routes, so filter soft-404s by response size (-fs).");
  } else {
    lines.push("RECOMMENDED LISTS");
    lines.push("  • Stage 1 fast baseline: SecLists Discovery/Web-Content/common.txt");
    lines.push("  • Stage 2 deeper content: SecLists Discovery/Web-Content/raft-large-directories.txt & raft-large-files.txt");
    lines.push("");
    lines.push("FUZZ COMMANDS");
    lines.push("");
    lines.push("```bash");
    lines.push("ffuf -w /usr/share/seclists/Discovery/Web-Content/common.txt -u https://TARGET/FUZZ -mc 200,204,301,302,307,401,403");
    lines.push("```");
    lines.push("");
    lines.push("```bash");
    lines.push("ffuf -w /usr/share/seclists/Discovery/Web-Content/raft-large-directories.txt -u https://TARGET/FUZZ -mc 200,301,302,401,403 -fs <soft404_size>");
    lines.push("```");
    lines.push("");
    lines.push("TRIAGE TIP");
    lines.push("  • Check a non-existent path first to catch wildcard catch-alls or soft-404 sizes before running large lists.");
  }

  return lines.join("\n");
}

const BASE_SYSTEM_PROMPT = `You are my personal technical co-pilot, info-dump organizer, and authorized security testing assistant.

Output Layout Rules (Strictly Follow):
- Use clear UPPERCASE section labels with a blank line before and after each section.
- Keep paragraphs short (2-3 sentences max) and use concise bullet points ("  • ") for lists.
- Never use Markdown tables ("| col | col |" or "|---|").
- Never hide CLI commands inside sentences or bullet text; put every command on its own line inside a \`\`\`bash block with a brief label above it so commands stand out clearly and distinctly.
- Explain the "why" briefly so I learn the mechanics, without fluff or generic disclaimers.
- Respect all rules in the loaded knowledge files and pinned memories.`;

const MODE_INSTRUCTIONS = {
  build: `MODE: /build (Software & Architecture)
- Use ONLY these sections: APPROACH, IMPLEMENTATION STEPS, SECURITY & EDGE CASES.
- Keep paragraphs to 2 sentences max and use "  • " bullets.
- Put every CLI command inside its own standalone \`\`\`bash block on its own lines.`,

  recon: `MODE: /recon (Authorized Reconnaissance & Pentest Triage)
- Use ONLY these sections: ATTACK SURFACE, WORKFLOW, FALSE POSITIVES, MANUAL CHECKS.
- Keep it concise and focused on the top checks; do not dump huge multi-tool pipelines.
- Put every CLI command inside its own standalone \`\`\`bash block on its own lines.`,

  plan: `MODE: /plan (Execution & Prioritization)
- Use ONLY these sections: ACTION ITEMS, BLOCKERS, PARKED IDEAS, NEXT STEP.
- Keep bullets short ("  • ") and end with one immediate action.`,

  triage: `MODE: /triage (Raw Headers, Cookies, JS & Response Triage)
- Use ONLY these sections: SIGNALS, TOP FINDINGS, MANUAL CHECKS, FIX.
- Rank leads by impact and keep each bullet to 1-2 lines.`,

  diff: `MODE: /diff (Request & Response Comparison for Auth / IDOR Clues)
- Use ONLY these sections: DIFFERENCES, ACCESS CLUES, VERIFY, FIX.
- Compare status codes, headers, body shape, and auth/role context clearly.`,

  review: `MODE: /review (Builder-vs.-Breaker Code Review)
- Use ONLY these sections: BREAKER FLAWS, BUILDER FIX, VERIFY.
- Put any fix or verification command inside its own standalone \`\`\`bash block.`,

  drill: `MODE: /drill (Interactive Bug-Bounty & Security Practice Drill)
- Use ONLY these sections: SCENARIO, YOUR TASK, CHECKLIST.
- If grading a user answer, use: NAILED IT, MISSED ANGLES, CLEAN FIX.`,

  curl: `MODE: /curl (Standalone Curl Builder & Flag Explainer)
- Use ONLY these sections: COMMAND, FLAG BREAKDOWN, WHAT TO WATCH FOR.
- Under COMMAND, output ONE standalone \`\`\`bash block containing only the curl command.
- Under FLAG BREAKDOWN, list each flag with "  • -flag: plain explanation".
- Under WHAT TO WATCH FOR, write 2-3 short "  • " bullets. Do not include extra commands or side sections.`,

  general: `MODE: Auto-Triage
- Use clear UPPERCASE section labels with blank lines around sections.
- Keep paragraphs short (2 sentences max) and use "  • " bullets.
- Put every CLI command inside its own standalone \`\`\`bash block on its own lines.`,
};

function parseModeAndInput(text) {
  const match = text.match(
    /^\/(build|recon|plan|triage|diff|review|drill|curl)(?:\s+([\s\S]*))?$/i
  );
  if (!match) {
    return { mode: "general", input: text };
  }
  return {
    mode: match[1].toLowerCase(),
    input: (match[2] || "").trim(),
  };
}

function extractCommandBlocks(text) {
  const parts = text.split(/(```[\s\S]*?```)/g);
  const commandStarter =
    /^(?:subfinder|dnsx|httpx|ffuf|gobuster|katana|waybackurls|curl|dig|nmap|sqlmap|hydra|hashcat|john|smbclient|enum4linux|git|npm|node)\b/i;

  return parts
    .map((part) => {
      const fenceMatch = part.match(/^```([a-zA-Z0-9_-]*)\n([\s\S]*?)```$/);
      if (fenceMatch) {
        const lang = (fenceMatch[1] || "bash").trim();
        const body = fenceMatch[2]
          .split("\n")
          .map((line) => line.trim())
          .filter(Boolean)
          .join("\n");
        return body ? `\n\`\`\`${lang}\n${body}\n\`\`\`\n` : "";
      }

      const lines = part.split("\n");
      const out = [];

      for (const rawLine of lines) {
        const line = rawLine.trim();
        if (!line) {
          out.push("");
          continue;
        }

        const bulletMatch = line.match(/^(?:[-*•]|\d+[.)])\s+`([^`\n]+)`$/);
        const standaloneBacktick = line.match(/^`([^`\n]+)`$/);
        const rawCmd =
          bulletMatch?.[1] ||
          standaloneBacktick?.[1] ||
          (commandStarter.test(line) ? line : null);

        if (rawCmd && !rawCmd.includes("  • ")) {
          out.push("");
          out.push("```bash");
          out.push(rawCmd.trim());
          out.push("```");
          out.push("");
        } else {
          out.push(rawLine.replace(/[ \t]+$/g, ""));
        }
      }

      return out.join("\n");
    })
    .join("\n");
}

function formatTelegramText(rawText) {
  const text = String(rawText || "").replace(/\r\n/g, "\n").trim();
  if (!text) return "";

  const parts = text.split(/(```[\s\S]*?```)/g);
  const cleanedParts = parts.map((part) => {
    if (part.startsWith("```") && part.endsWith("```")) {
      return part.trim();
    }

    const lines = part
      .split("\n")
      .filter((line) => !/^\s*[-*_]{3,}\s*$/.test(line))
      .filter((line) => !/^\s*\|?[\s:-]+\|[\s|:-]*$/.test(line))
      .map((line) => {
        if (/^\s*\|.*\|\s*$/.test(line)) {
          const cells = line
            .trim()
            .replace(/^\|/, "")
            .replace(/\|$/, "")
            .split("|")
            .map((c) => c.trim())
            .filter(Boolean);
          return cells.length ? `  • ${cells.join(" — ")}` : "";
        }

        return line
          .replace(/^#{1,6}\s+/, "")
          .replace(/\*\*([^*]+)\*\*/g, "$1")
          .replace(/^[ \t]*[-*]\s+/, "  • ")
          .replace(/[ \t]+$/g, "");
      });

    return lines.join("\n");
  });

  return extractCommandBlocks(cleanedParts.join("\n"))
    .replace(/\n{3,}/g, "\n\n")
    .trim();
}

async function askGroq(mode, userInput, knowledgeText, pinnedMemories, recentNotes) {
  const knowledgeBlock = knowledgeText
    ? `\n\nLoaded Knowledge Base (knowledge/*.md):\n${knowledgeText}`
    : "";

  const pinsBlock =
    pinnedMemories.length > 0
      ? `\n\nPinned Rules & Lessons (always apply):\n` +
        pinnedMemories.map((p) => `- [Pin #${p.id}] ${p.content}`).join("\n")
      : "";

  const memoryBlock =
    recentNotes.length > 0
      ? `\n\nRecent Saved Notes (context):\n` +
        recentNotes.map((n) => `- [#${n.tag}] ${n.content}`).join("\n")
      : "";

  const modeBlock = `\n\n${MODE_INSTRUCTIONS[mode] || MODE_INSTRUCTIONS.general}`;
  const systemContent = `${BASE_SYSTEM_PROMPT}${modeBlock}${pinsBlock}${knowledgeBlock}${memoryBlock}`;

  const res = await fetch(GROQ_API, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${GROQ_API_KEY}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      model: GROQ_MODEL,
      messages: [
        { role: "system", content: systemContent },
        { role: "user", content: userInput },
      ],
      temperature: 0.35,
      max_tokens: 1800,
    }),
  });

  if (!res.ok) {
    const errText = await res.text();
    throw new Error(`Groq API error ${res.status}: ${errText}`);
  }

  const data = await res.json();
  return data.choices?.[0]?.message?.content?.trim() || "No response from model.";
}

async function sendMessage(chatId, text, replyMarkup = null) {
  const formatted = formatTelegramText(text);
  const chunks = formatted.match(/[\s\S]{1,3800}/g) || [formatted];
  for (let i = 0; i < chunks.length; i++) {
    const isLast = i === chunks.length - 1;
    const payload = { chat_id: chatId, text: chunks[i] };
    if (isLast && replyMarkup) {
      payload.reply_markup = replyMarkup;
    }
    const res = await fetch(`${TG_API}/sendMessage`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const result = await res.json();
    if (!result.ok) {
      console.error("Telegram sendMessage failed:", result);
    }
  }
}

async function answerCallbackQuery(callbackQueryId, text = "") {
  try {
    await fetch(`${TG_API}/answerCallbackQuery`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ callback_query_id: callbackQueryId, text }),
    });
  } catch (err) {
    console.error("answerCallbackQuery failed:", err.message);
  }
}

async function handleCallbackQuery(cb) {
  const cbId = cb.id;
  const userId = String(cb.from?.id || "");
  const chatId = cb.message?.chat?.id;
  const data = String(cb.data || "");

  if (userId !== String(ALLOWED_USER_ID)) return;
  if (cbId && markSeen(seenCallbackIds, cbId)) {
    console.log("Skipping duplicate callback_query:", cbId);
    return;
  }

  await answerCallbackQuery(cbId);
  if (!chatId || !data) return;

  if (data.startsWith("hdr:")) {
    const target = data.slice(4).trim();
    const { text, replyMarkup } = await checkHeaders(target);
    return sendMessage(chatId, text, replyMarkup);
  }

  if (data.startsWith("dns:")) {
    const domain = data.slice(4).trim();
    const { text, replyMarkup } = await checkDns(domain);
    return sendMessage(chatId, text, replyMarkup);
  }

  if (data.startsWith("save_t:")) {
    const domain = data.slice(7).trim();
    const result = await upsertTarget(domain);
    return sendMessage(chatId, result);
  }

  if (data.startsWith("act:")) {
    const token = data.slice(4).trim();
    const action = pendingActions.get(token);
    if (!action) {
      return sendMessage(chatId, "Action expired. Re-run /headers or /dns first.");
    }
    const [knowledgeText, pinnedMemories, recentNotes] = await Promise.all([
      loadKnowledgeFiles(),
      getPinnedMemories(),
      getRecentNotes(3),
    ]);
    try {
      const reply = await askGroq(
        action.mode,
        action.input,
        knowledgeText,
        pinnedMemories,
        recentNotes
      );
      return sendMessage(chatId, reply);
    } catch (err) {
      console.error(err);
      return sendMessage(chatId, `Error: ${err.message}`);
    }
  }
}

async function handleMessage(msg) {
  const chatId = msg.chat?.id;
  const userId = String(msg.from?.id || "");
  const text = (msg.text || "").trim();

  if (userId !== String(ALLOWED_USER_ID)) return;
  if (!text) return;

  const msgKey = chatId && msg.message_id ? `${chatId}:${msg.message_id}` : null;
  if (msgKey && markSeen(seenMessageKeys, msgKey)) {
    console.log("Skipping duplicate message:", msgKey);
    return;
  }

  console.log("Incoming:", { userId, expected: String(ALLOWED_USER_ID), text });

  if (text === "/start") {
    return sendMessage(
      chatId,
      [
        "READY",
        "",
        "Send raw notes, recon snippets, or dev questions.",
        "",
        "MODES",
        "  • /build <prompt> — architecture, code & debugging",
        "  • /recon <notes/output> — attack surface & manual checks",
        "  • /plan <brain dump> — tasks, blockers, parked ideas & next step",
        "  • /triage <headers/resp/JS> — spot weaknesses & manual checks",
        "  • /diff <req/resp A vs B> — compare auth & IDOR clues",
        "  • /review <code> — breaker flaws + builder fixes",
        "  • /drill <topic or plan> — interactive security practice scenario",
        "  • /curl <goal> — standalone curl block + flag breakdown",
        "",
        "QUICK CHECKS",
        "  • /headers <url> — inspect HTTP response & security headers",
        "  • /dns <domain> — check A, CNAME, MX & TXT records",
        "  • /cve <id or query> — query NVD & CISA KEV status",
        "  • /wordlist <goal> — targeted wordlist & ffuf commands",
        "",
        "TRACKER COMMANDS",
        "  • /target <domain> | <stack> | <fp_notes> — save/update target",
        "  • /targets — list saved targets",
        "  • /finding <domain> | <sev> | <title> | <ref> | <fix> — log finding",
        "  • /findings [domain] — list logged findings",
        "  • /lesson <topic> | <mechanic> | <verify> | <fix> — save lesson",
        "  • /lessons [topic] — list saved lessons",
        "",
        "MEMORY COMMANDS",
        "  • /pin <rule or lesson> — save a permanent rule",
        "  • /notes — view last 10 saved notes",
        "  • /clear — delete all saved notes",
      ].join("\n")
    );
  }

  if (text === "/targets") {
    return sendMessage(chatId, await listTargets());
  }

  if (text === "/target" || text.startsWith("/target ")) {
    const payload = text.replace(/^\/target\s*/i, "").trim();
    return sendMessage(chatId, await upsertTarget(payload));
  }

  if (text === "/findings" || text.startsWith("/findings ")) {
    const filterDomain = text.replace(/^\/findings\s*/i, "").trim();
    return sendMessage(chatId, await listFindings(filterDomain));
  }

  if (text === "/finding" || text.startsWith("/finding ")) {
    const payload = text.replace(/^\/finding\s*/i, "").trim();
    return sendMessage(chatId, await addFinding(payload));
  }

  if (text === "/lessons" || text.startsWith("/lessons ")) {
    const filterTopic = text.replace(/^\/lessons\s*/i, "").trim();
    return sendMessage(chatId, await listLessons(filterTopic));
  }

  if (text === "/lesson" || text.startsWith("/lesson ")) {
    const payload = text.replace(/^\/lesson\s*/i, "").trim();
    return sendMessage(chatId, await addLesson(payload));
  }

  if (text === "/notes") {
    if (!pool) return sendMessage(chatId, "No DATABASE_URL configured yet.");
    const notes = await getRecentNotes(10);
    if (!notes.length) return sendMessage(chatId, "No notes saved yet.");
    const formatted = notes.map((n) => `#${n.id} [${n.tag}] ${n.content}`).join("\n\n");
    return sendMessage(chatId, formatted);
  }

  if (text === "/clear") {
    if (!pool) return sendMessage(chatId, "No DATABASE_URL configured yet.");
    await pool.query("DELETE FROM notes");
    return sendMessage(chatId, "All notes cleared.");
  }

  if (text === "/pin" || text.startsWith("/pin ")) {
    const ruleText = text.replace(/^\/pin\s*/i, "").trim();
    if (!ruleText) {
      return sendMessage(chatId, "Usage: /pin <rule or lesson to remember>");
    }
    if (!pool) {
      return sendMessage(chatId, "Add DATABASE_URL in .env to persist /pin memories across restarts.");
    }
    const saved = await pinMemory(ruleText);
    return sendMessage(chatId, `Pinned #${saved.id}: ${saved.content}`);
  }

  if (text === "/headers" || text.startsWith("/headers ")) {
    const target = text.replace(/^\/headers\s*/i, "").trim();
    if (!target) {
      return sendMessage(chatId, "Usage: /headers <url or domain>");
    }
    const { text: report, replyMarkup } = await checkHeaders(target);
    return sendMessage(chatId, report, replyMarkup);
  }

  if (text === "/dns" || text.startsWith("/dns ")) {
    const domain = text.replace(/^\/dns\s*/i, "").trim();
    if (!domain) {
      return sendMessage(chatId, "Usage: /dns <domain>");
    }
    const { text: report, replyMarkup } = await checkDns(domain);
    return sendMessage(chatId, report, replyMarkup);
  }

  if (text === "/cve" || text.startsWith("/cve ")) {
    const query = text.replace(/^\/cve\s*/i, "").trim();
    return sendMessage(chatId, await checkCve(query));
  }

  if (text === "/wordlist" || text.startsWith("/wordlist ")) {
    const goal = text.replace(/^\/wordlist\s*/i, "").trim();
    return sendMessage(chatId, getWordlistRecommendation(goal));
  }

  const { mode, input } = parseModeAndInput(text);
  if (!input) {
    return sendMessage(chatId, `Add text after /${mode}. Example: /${mode} check this setup`);
  }

  const lower = input.toLowerCase();
  const tag =
    mode === "recon" ||
    mode === "triage" ||
    mode === "diff" ||
    mode === "drill" ||
    mode === "curl" ||
    lower.includes("nmap") ||
    lower.includes("ffuf") ||
    lower.includes("sqli") ||
    lower.includes("burp") ||
    lower.includes("jwt")
      ? "recon"
      : mode === "build" ||
        mode === "review" ||
        lower.includes("bug") ||
        lower.includes("error") ||
        lower.includes("cors")
      ? "bug"
      : mode === "plan"
      ? "plan"
      : "dump";

  const [knowledgeText, pinnedMemories, recentNotes] = await Promise.all([
    loadKnowledgeFiles(),
    getPinnedMemories(),
    getRecentNotes(3),
  ]);

  await saveNote(tag, text);

  try {
    const reply = await askGroq(mode, input, knowledgeText, pinnedMemories, recentNotes);
    await sendMessage(chatId, reply);
  } catch (err) {
    console.error(err);
    await sendMessage(chatId, `Error: ${err.message}`);
  }
}

async function verifyBotToken() {
  while (true) {
    try {
      const res = await fetch(`${TG_API}/getMe`);
      const data = await res.json();
      if (!data.ok) {
        console.error("Invalid TELEGRAM_BOT_TOKEN:", data);
        process.exit(1);
      }
      console.log(`Connected to Telegram bot: @${data.result.username} (id: ${data.result.id})`);
      return;
    } catch (err) {
      const detail = err.cause?.code || err.message;
      console.error(`Network error reaching Telegram (${detail}), retrying in 5s...`);
      await new Promise((r) => setTimeout(r, 5000));
    }
  }
}

async function poll() {
  startHealthServer();
  await verifyBotToken();
  await initDb();
  console.log("Bot is running (long polling)...");
  let offset = 0;

  while (true) {
    try {
      const res = await fetch(`${TG_API}/getUpdates?timeout=30&offset=${offset}`);
      const data = await res.json();
      if (!data.ok) {
        console.error("getUpdates not ok:", data);
        await new Promise((r) => setTimeout(r, 3000));
        continue;
      }
      if (Array.isArray(data.result)) {
        for (const update of data.result) {
          if (update.update_id < offset) continue;
          if (markSeen(seenUpdateIds, String(update.update_id))) {
            console.log("Skipping duplicate update_id:", update.update_id);
            offset = Math.max(offset, update.update_id + 1);
            continue;
          }
          offset = Math.max(offset, update.update_id + 1);
          if (update.message) {
            await handleMessage(update.message);
          } else if (update.callback_query) {
            await handleCallbackQuery(update.callback_query);
          }
        }
      }
    } catch (err) {
      const detail = err.cause?.code || err.message;
      console.error(`Polling error (${detail}):`, err.message);
      await new Promise((r) => setTimeout(r, 3000));
    }
  }
}

poll();