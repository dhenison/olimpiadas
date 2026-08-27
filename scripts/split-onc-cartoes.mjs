import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { createCanvas } from "@napi-rs/canvas";
import { getDocument } from "pdfjs-dist/legacy/build/pdf.mjs";
import xlsx from "xlsx";

const ROOT = "C:/Users/Micro/Documents/Olimpiada";
const PDF_PATH = join(ROOT, "cartao de acesso onc.pdf");
const XLSX_PATH = join(ROOT, "alunos.xlsx");
const OUT_DIR = join(ROOT, "cartoes-onc");
const PDFJS = join(ROOT, "node_modules", "pdfjs-dist");
// PDF é 72 dpi. Escala 4 ≈ 288 dpi; JPEG alto evita o borrão da extração anterior.
const SCALE = 4;
const JPEG_QUALITY = 0.98;

function dirPath(absPath) {
  return absPath.replace(/\\/g, "/").replace(/\/?$/, "/");
}

function onlyDigits(value) {
  return String(value || "").replace(/\D/g, "");
}

function sha256Hex(text) {
  return createHash("sha256").update(String(text), "utf8").digest("hex");
}

function normalizeEmail(value) {
  return String(value || "").trim().toLowerCase();
}

function normalizeName(value) {
  return String(value || "")
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .replace(/[^a-zA-Z0-9 ]/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .toUpperCase();
}

function firstLastKey(norm) {
  const particles = new Set(["DA", "DE", "DO", "DOS", "DAS", "E", "DI", "DU", "DEL"]);
  const tokens = norm.split(" ").filter(Boolean);
  if (tokens.length < 2) return "";
  return `${tokens[0]} ${tokens[tokens.length - 1]}`;
}

function loadRegistered() {
  const wb = xlsx.readFile(XLSX_PATH);
  const rows = xlsx.utils.sheet_to_json(wb.Sheets.Credenciais_RVS, { defval: "" });
  const byEmail = new Map();
  const nameCounts = new Map();
  const firstLastCounts = new Map();
  const records = [];
  let skipped = 0;
  for (const row of rows) {
    const cpf = onlyDigits(row.CPF);
    const nome = String(row.Nome || "").trim();
    const email = normalizeEmail(row.Email);
    if (cpf.length !== 11) {
      skipped += 1;
      continue;
    }
    const rec = { cpf, nome, email };
    records.push(rec);
    if (email && !byEmail.has(email)) byEmail.set(email, rec);
    const nkey = normalizeName(nome);
    if (nkey) nameCounts.set(nkey, (nameCounts.get(nkey) || 0) + 1);
    const fl = firstLastKey(nkey);
    if (fl) firstLastCounts.set(fl, (firstLastCounts.get(fl) || 0) + 1);
  }
  const byName = new Map();
  const byFirstLast = new Map();
  for (const rec of records) {
    const nkey = normalizeName(rec.nome);
    if (nkey && nameCounts.get(nkey) === 1 && !byName.has(nkey)) byName.set(nkey, rec);
    const fl = firstLastKey(nkey);
    if (fl && firstLastCounts.get(fl) === 1 && !byFirstLast.has(fl)) byFirstLast.set(fl, rec);
  }
  return { byEmail, byName, byFirstLast, registered: rows.length, skipped };
}

function resolveStudent(card, registered) {
  if (card.email && registered.byEmail.has(card.email)) return registered.byEmail.get(card.email);
  const nkey = normalizeName(card.name);
  if (nkey && registered.byName.has(nkey)) return registered.byName.get(nkey);
  const fl = firstLastKey(nkey);
  if (fl && registered.byFirstLast.has(fl)) return registered.byFirstLast.get(fl);
  return null;
}

class NodeCanvasFactory {
  create(width, height) {
    const canvas = createCanvas(width, height);
    return { canvas, context: canvas.getContext("2d") };
  }
  reset(canvasAndContext, width, height) {
    canvasAndContext.canvas.width = width;
    canvasAndContext.canvas.height = height;
  }
  destroy(canvasAndContext) {
    canvasAndContext.canvas.width = 0;
    canvasAndContext.canvas.height = 0;
    canvasAndContext.canvas = null;
    canvasAndContext.context = null;
  }
}

function cardsFromPage(textContent, pageHeight) {
  const items = textContent.items
    .map((it) => ({
      str: String(it.str || "").trim(),
      y: it.transform ? it.transform[5] : 0
    }))
    .filter((it) => it.str);
  const mid = pageHeight / 2;

  function half(inHalf) {
    const group = items.filter(inHalf);
    const emailItem = group.find((it) => it.str.includes("@"));
    const grade = group.find((it) => /Ano do Ensino/i.test(it.str));
    let name = "";
    if (grade) {
      const above = group
        .filter((it) => it.y > grade.y + 1 && !it.str.includes("@") && !/^https?:/i.test(it.str) && !/^\d+$/.test(it.str))
        .sort((a, b) => a.y - b.y);
      name = above[0]?.str || "";
    }
    return {
      email: emailItem ? normalizeEmail(emailItem.str) : "",
      name
    };
  }

  return [
    half((it) => it.y >= mid),
    half((it) => it.y < mid)
  ];
}

const registered = loadRegistered();
mkdirSync(OUT_DIR, { recursive: true });

const data = new Uint8Array(readFileSync(PDF_PATH));
const canvasFactory = new NodeCanvasFactory();
const doc = await getDocument({
  data,
  disableWorker: true,
  isEvalSupported: false,
  canvasFactory,
  cMapUrl: dirPath(join(PDFJS, "cmaps")),
  cMapPacked: true,
  standardFontDataUrl: dirPath(join(PDFJS, "standard_fonts")),
  wasmUrl: dirPath(join(PDFJS, "wasm")),
  iccUrl: dirPath(join(PDFJS, "iccs"))
}).promise;

const usedCpfs = new Set();
const stats = {
  pages: doc.numPages,
  registered: registered.registered,
  saved: 0,
  unmatchedPdf: 0,
  duplicateCpf: 0,
  cardsDetected: 0
};

const pageLimit = Number(process.env.ONC_LIMIT || 0);

for (let n = 1; n <= doc.numPages; n++) {
  if (pageLimit && n > pageLimit) break;
  const page = await doc.getPage(n);
  const view = page.view;
  const pageHeight = view[3] - view[1];
  const content = await page.getTextContent();
  const cards = cardsFromPage(content, pageHeight);
  const viewport = page.getViewport({ scale: SCALE });
  const width = Math.ceil(viewport.width);
  const height = Math.ceil(viewport.height);
  const full = canvasFactory.create(width, height);
  full.context.imageSmoothingEnabled = false;
  await page.render({
    canvasContext: full.context,
    viewport,
    canvasFactory,
    intent: "print",
    background: "#FFFFFF"
  }).promise;

  const halfH = Math.floor(height / 2);
  const halves = [
    { card: cards[0], sy: 0 },
    { card: cards[1], sy: halfH }
  ];

  for (const half of halves) {
    const hasSignal = Boolean(half.card.email || half.card.name);
    if (!hasSignal) continue;
    stats.cardsDetected += 1;
    const rec = resolveStudent(half.card, registered);
    if (!rec) {
      stats.unmatchedPdf += 1;
      continue;
    }
    if (usedCpfs.has(rec.cpf)) {
      stats.duplicateCpf += 1;
      continue;
    }
    usedCpfs.add(rec.cpf);
    const dest = createCanvas(width, halfH);
    const ctx = dest.getContext("2d");
    ctx.imageSmoothingEnabled = false;
    ctx.fillStyle = "#ffffff";
    ctx.fillRect(0, 0, width, halfH);
    ctx.drawImage(full.canvas, 0, half.sy, width, halfH, 0, 0, width, halfH);
    const hash = sha256Hex(rec.cpf);
    writeFileSync(join(OUT_DIR, `${hash}.jpg`), dest.toBuffer("image/jpeg", JPEG_QUALITY));
    stats.saved += 1;
  }

  canvasFactory.destroy(full);
  page.cleanup();
  if (n % 25 === 0 || n === doc.numPages) {
    console.log(JSON.stringify({ progress: n, of: doc.numPages, saved: stats.saved, unmatchedPdf: stats.unmatchedPdf, cardsDetected: stats.cardsDetected }));
  }
}

const missingRegistered = registered.registered - registered.skipped - usedCpfs.size;
writeFileSync(
  join(OUT_DIR, "_stats.json"),
  JSON.stringify({
    ...stats,
    skippedInvalidRows: registered.skipped,
    registeredWithoutCard: missingRegistered,
    scale: SCALE,
    jpegQuality: JPEG_QUALITY,
    generatedAt: new Date().toISOString()
  }, null, 2)
);

console.log(JSON.stringify({ done: true, ...stats, registeredWithoutCard: missingRegistered }));
