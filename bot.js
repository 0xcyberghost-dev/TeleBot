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

const MAX_SEEN_IDS = 1000;
const seenUpdateIds = new Set();
const seenMessageKeys = new Set();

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
        return val ? `- ${k}: ${val}` : null;
      })
      .filter(Boolean);

    return [
      `HEADERS REPORT — ${target}`,
      "",
      `Status: ${res.status}`,
      "",
      "Headers Found:",
      found.length ? found.join("\n") : "- none from checked list",
    ].join("\n");
  } catch (err) {
    return `Header check failed: ${err.message}`;
  } finally {
    clearTimeout(timeout);
  }
}

async function checkDns(domain) {
  const host = domain.replace(/^https?:\/\//i, "").split("/")[0].trim();
  if (!host) return "Usage: /dns <domain>";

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

  return [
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
}

const BASE_SYSTEM_PROMPT = `You are my personal technical co-pilot, info-dump organizer, and authorized security testing assistant.

Core Operating Rules:
- Keep responses sharp, direct, structured, and immediately actionable.
- Respect all rules in the loaded knowledge files and pinned memories.
- For security/recon queries, assume authorized labs or targets I explicitly own/test; focus on attack surface mapping, manual verification steps, and safe tooling commands.
- For build/architecture questions, favor clean, practical, low-cost/free-tier solutions with strong security defaults (parameterized queries, server-side authorization, safe cookie/session handling).`;

const MODE_INSTRUCTIONS = {
  build: `MODE: /build (Software & Architecture)
- Design or debug cleanly using my stack and security rules from the knowledge files.
- Give concrete file/endpoint/schema/code steps, edge cases, and security checks. Avoid bloat.`,

  recon: `MODE: /recon (Authorized Reconnaissance & Pentest Triage)
- Break down the attack surface (hosts/ports/endpoints, parameters, auth/session signals, tech stack).
- Provide prioritized manual verification checks and specific CLI/testing commands tailored to what was observed.`,

  plan: `MODE: /plan (Execution & Prioritization)
- Turn raw thoughts/tasks into: Action Items, Blockers/Risks, Parked Ideas.
- End with the single highest-impact next step to take right now.`,

  general: `MODE: Auto-Triage
- If it is a raw brain dump: extract Action Items, Blockers/Bugs, Parked Ideas + single highest-impact next step.
- If it is recon/pentest notes or tool output: summarize attack surface + top 3-5 prioritized manual checks.
- If it is a build/code question: give a direct, secure implementation answer.`,
};

function parseModeAndInput(text) {
  const match = text.match(/^\/(build|recon|plan)(?:\s+([\s\S]*))?$/i);
  if (!match) {
    return { mode: "general", input: text };
  }
  return {
    mode: match[1].toLowerCase(),
    input: (match[2] || "").trim(),
  };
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

async function sendMessage(chatId, text) {
  const chunks = text.match(/[\s\S]{1,4000}/g) || [text];
  for (const chunk of chunks) {
    const res = await fetch(`${TG_API}/sendMessage`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ chat_id: chatId, text: chunk }),
    });
    const result = await res.json();
    if (!result.ok) {
      console.error("Telegram sendMessage failed:", result);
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
        "Ready. Send raw notes, recon snippets, or dev questions.",
        "",
        "Modes:",
        "/build <prompt> — architecture, code & debugging",
        "/recon <notes/output> — attack surface & manual checks",
        "/plan <brain dump> — tasks, blockers, parked ideas & next step",
        "",
        "Quick checks:",
        "/headers <url> — inspect HTTP response & security headers",
        "/dns <domain> — check A, CNAME, MX & TXT records",
        "",
        "Memory commands:",
        "/pin <rule or lesson> — save a permanent rule",
        "/notes — view last 10 saved notes",
        "/clear — delete all saved notes",
      ].join("\n")
    );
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
    return sendMessage(chatId, await checkHeaders(target));
  }

  if (text === "/dns" || text.startsWith("/dns ")) {
    const domain = text.replace(/^\/dns\s*/i, "").trim();
    if (!domain) {
      return sendMessage(chatId, "Usage: /dns <domain>");
    }
    return sendMessage(chatId, await checkDns(domain));
  }

  const { mode, input } = parseModeAndInput(text);
  if (!input) {
    return sendMessage(chatId, `Add text after /${mode}. Example: /${mode} check this setup`);
  }

  const lower = input.toLowerCase();
  const tag =
    mode === "recon" ||
    lower.includes("nmap") ||
    lower.includes("ffuf") ||
    lower.includes("sqli") ||
    lower.includes("burp") ||
    lower.includes("jwt")
      ? "recon"
      : mode === "build" || lower.includes("bug") || lower.includes("error") || lower.includes("cors")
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