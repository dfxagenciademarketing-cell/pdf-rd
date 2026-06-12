const http = require("http");
const https = require("https");
const fs = require("fs");
const fsp = require("fs/promises");
const path = require("path");
const crypto = require("crypto");
const { spawn } = require("child_process");

const root = __dirname;
const port = Number(process.env.PORT || 8000);
const host = process.env.HOST || "127.0.0.1";
const baseUrl = (process.env.PUBLIC_BASE_URL || `http://127.0.0.1:${port}`).replace(/\/+$/, "");
const dataDir = process.env.DATA_DIR ? path.resolve(process.env.DATA_DIR) : path.join(root, "data");
const reportsDir = path.join(dataDir, "reports");
const pdfDir = path.join(dataDir, "pdf");
const storeFile = path.join(dataDir, "store.json");
const sessionHours = Number(process.env.SESSION_HOURS || 8);
const maxBodySize = Number(process.env.MAX_UPLOAD_MB || 15) * 1024 * 1024;
const isSecureCookie = baseUrl.startsWith("https://");
const authRequired = process.env.AUTH_REQUIRED === "true";
const loginAttempts = new Map();
const printTokens = new Map();

const types = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".png": "image/png",
  ".pdf": "application/pdf",
  ".json": "application/json; charset=utf-8"
};

const defaultStore = {
  users: [{
    id: "owner",
    name: "Administrador PDF.RD",
    email: process.env.PDFRD_ADMIN_EMAIL || "admin@pdfrd.com",
    password: hashPassword(process.env.PDFRD_ADMIN_PASSWORD || "change-me-before-publishing"),
    role: "admin",
    createdAt: new Date().toISOString()
  }],
  sessions: {},
  resetTokens: {},
  branding: {
    productName: "PDF.RD",
    firmName: "Sua marca",
    monogram: "PR",
    primaryColor: "#111111",
    accentColor: "#caa85d",
    paperColor: "#f5f1e8",
    logoDataUrl: "",
    retentionDays: 30,
    saveUploads: false,
    privacyMode: true,
    defaultModel: "executivo"
  },
  reports: [],
  shares: []
};

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString("hex");
  const hash = crypto.pbkdf2Sync(String(password), salt, 210000, 32, "sha256").toString("hex");
  return `pbkdf2$${salt}$${hash}`;
}

function legacyHashPassword(password) {
  return crypto.createHash("sha256").update(`pdf-rd:${password}`).digest("hex");
}

function verifyPassword(user, password) {
  const stored = String(user.password || "");
  if (stored.startsWith("pbkdf2$")) {
    const [, salt, hash] = stored.split("$");
    const attempted = crypto.pbkdf2Sync(String(password), salt, 210000, 32, "sha256");
    const expected = Buffer.from(hash, "hex");
    return expected.length === attempted.length && crypto.timingSafeEqual(expected, attempted);
  }
  return stored === legacyHashPassword(password);
}

async function ensureStore() {
  await fsp.mkdir(reportsDir, { recursive: true });
  await fsp.mkdir(pdfDir, { recursive: true });
  try {
    await fsp.access(storeFile);
  } catch {
    await writeJson(storeFile, defaultStore);
  }
}

async function readStore() {
  await ensureStore();
  const store = JSON.parse(await fsp.readFile(storeFile, "utf8"));
  store.sessions = store.sessions || {};
  store.resetTokens = store.resetTokens || {};
  store.branding = {
    ...defaultStore.branding,
    ...(store.branding || {})
  };
  store.reports = Array.isArray(store.reports) ? store.reports : [];
  store.users = Array.isArray(store.users) && store.users.length ? store.users : defaultStore.users;
  applyAdminEnv(store);
  return store;
}

async function writeStore(store) {
  await writeJson(storeFile, store);
}

async function writeJson(file, value) {
  await fsp.mkdir(path.dirname(file), { recursive: true });
  await fsp.writeFile(file, JSON.stringify(value, null, 2), "utf8");
}

function applyAdminEnv(store) {
  const email = process.env.PDFRD_ADMIN_EMAIL;
  const password = process.env.PDFRD_ADMIN_PASSWORD;
  if (!email && !password) return;
  const admin = store.users.find((user) => user.id === "owner") || store.users[0];
  if (email) admin.email = email;
  if (password) admin.password = hashPassword(password);
}

function send(response, status, body, headers = {}) {
  response.writeHead(status, { ...securityHeaders(), ...headers });
  response.end(body);
}

function securityHeaders() {
  return {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()"
  };
}

function json(response, status, body, headers = {}) {
  send(response, status, JSON.stringify(body), {
    "Content-Type": "application/json; charset=utf-8",
    ...headers
  });
}

function parseCookies(request) {
  return String(request.headers.cookie || "").split(";").reduce((cookies, part) => {
    const index = part.indexOf("=");
    if (index > -1) cookies[part.slice(0, index).trim()] = decodeURIComponent(part.slice(index + 1));
    return cookies;
  }, {});
}

async function currentUser(request) {
  const store = await readStore();
  if (!authRequired) {
    return {
      store,
      user: { id: "public-session", name: "Visitante", email: "", role: "guest" },
      sessionId: null
    };
  }
  const sessionId = parseCookies(request).pdfrd_session;
  const session = sessionId && store.sessions[sessionId];
  if (!session || new Date(session.expiresAt) < new Date()) return { store, user: null, sessionId: null };
  const user = store.users.find((item) => item.id === session.userId);
  return { store, user, sessionId };
}

function requireUser(result, response) {
  if (!result.user) {
    json(response, 401, { error: "Faça login para continuar." });
    return false;
  }
  return true;
}

async function readBody(request, limit = maxBodySize) {
  const chunks = [];
  let size = 0;
  for await (const chunk of request) {
    size += chunk.length;
    if (size > limit) throw new Error("Arquivo muito grande.");
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

async function readJson(request) {
  const body = await readBody(request);
  if (!body.length) return {};
  return JSON.parse(body.toString("utf8"));
}

function safeReport(report, includeRows = false) {
  const output = { ...report };
  if (!includeRows) delete output.rows;
  return output;
}

function canAccessReport(user, report) {
  if (!user || !report) return false;
  return report.ownerId === user.id || user.role === "admin";
}

function slug(text) {
  return String(text || "relatorio")
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-|-$/g, "")
    .slice(0, 70) || "relatorio";
}

function sessionCookie(sessionId) {
  const maxAge = Math.max(1, Math.floor(sessionHours * 60 * 60));
  const secure = isSecureCookie ? "; Secure" : "";
  return `pdfrd_session=${encodeURIComponent(sessionId)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAge}${secure}`;
}

function clearSessionCookie() {
  const secure = isSecureCookie ? "; Secure" : "";
  return `pdfrd_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0${secure}`;
}

function loginKey(request) {
  return request.headers["x-forwarded-for"] || request.socket.remoteAddress || "local";
}

function allowLoginAttempt(request) {
  const key = loginKey(request);
  const now = Date.now();
  const attempt = loginAttempts.get(key);
  if (!attempt || now > attempt.resetAt) return true;
  return attempt.count < 8;
}

function recordFailedLogin(request) {
  const key = loginKey(request);
  const now = Date.now();
  const attempt = loginAttempts.get(key);
  if (!attempt || now > attempt.resetAt) {
    loginAttempts.set(key, { count: 1, resetAt: now + 15 * 60 * 1000 });
    return;
  }
  attempt.count += 1;
}

function clearLoginAttempts(request) {
  loginAttempts.delete(loginKey(request));
}

function isEmail(value) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(String(value || "").trim());
}

function validatePassword(password) {
  const value = String(password || "");
  if (value.length < 8) return "A senha precisa ter pelo menos 8 caracteres.";
  if (!/[A-Za-z]/.test(value) || !/\d/.test(value)) return "Use letras e números na senha.";
  return "";
}

function normalizeEmail(value) {
  return String(value || "").trim().toLowerCase();
}

function publicResetUrl(token) {
  return `${baseUrl}/reset/${encodeURIComponent(token)}`;
}

function createSession(store, user) {
  const sessionId = crypto.randomBytes(24).toString("hex");
  store.sessions[sessionId] = {
    userId: user.id,
    createdAt: new Date().toISOString(),
    expiresAt: new Date(Date.now() + 1000 * 60 * 60 * sessionHours).toISOString()
  };
  return sessionId;
}

function removeUserSessions(store, userId) {
  for (const [sessionId, session] of Object.entries(store.sessions || {})) {
    if (session.userId === userId) delete store.sessions[sessionId];
  }
}

async function sendPasswordResetEmail(email, resetUrl) {
  if (!process.env.RESEND_API_KEY) {
    console.warn(`Link de redefinição para ${email}: ${resetUrl}`);
    return false;
  }
  const payload = JSON.stringify({
    from: process.env.PASSWORD_RESET_FROM || "PDF.RD <noreply@pdfrd.com>",
    to: [email],
    subject: "Redefinição de senha do PDF.RD",
    html: `<p>Recebemos uma solicitação para redefinir sua senha no PDF.RD.</p><p><a href="${resetUrl}">Clique aqui para criar uma nova senha</a>.</p><p>Este link expira em 30 minutos.</p>`
  });
  await new Promise((resolve, reject) => {
    const request = https.request({
      hostname: "api.resend.com",
      path: "/emails",
      method: "POST",
      headers: {
        "Authorization": `Bearer ${process.env.RESEND_API_KEY}`,
        "Content-Type": "application/json",
        "Content-Length": Buffer.byteLength(payload)
      }
    }, (response) => {
      let body = "";
      response.on("data", (chunk) => body += chunk);
      response.on("end", () => response.statusCode >= 200 && response.statusCode < 300 ? resolve() : reject(new Error(body || "Falha ao enviar e-mail.")));
    });
    request.on("error", reject);
    request.write(payload);
    request.end();
  });
  return true;
}

async function handleApi(request, response, url) {
  const auth = await currentUser(request);

  if (request.method === "POST" && url.pathname === "/api/login") {
    if (!allowLoginAttempt(request)) {
      json(response, 429, { error: "Muitas tentativas. Aguarde alguns minutos e tente novamente." });
      return;
    }
    const body = await readJson(request);
    const store = auth.store;
    const user = store.users.find((item) => item.email.toLowerCase() === String(body.email || "").toLowerCase());
    if (!user) {
      recordFailedLogin(request);
      json(response, 401, { error: "Login inválido. Verifique o e-mail informado." });
      return;
    }
    if (!verifyPassword(user, String(body.password || ""))) {
      recordFailedLogin(request);
      json(response, 401, { error: "Senha incorreta. Tente novamente ou use Esqueci minha senha." });
      return;
    }
    clearLoginAttempts(request);
    if (!String(user.password || "").startsWith("pbkdf2$")) {
      user.password = hashPassword(String(body.password || ""));
    }

    const sessionId = createSession(store, user);
    await writeStore(store);
    json(response, 200, { user: publicUser(user) }, {
      "Set-Cookie": sessionCookie(sessionId)
    });
    return;
  }

  if (request.method === "POST" && url.pathname === "/api/signup") {
    const body = await readJson(request);
    const store = auth.store;
    const name = String(body.name || "").trim();
    const email = normalizeEmail(body.email);
    const password = String(body.password || "");
    const passwordError = validatePassword(password);
    if (!name) {
      json(response, 400, { error: "Informe seu nome." });
      return;
    }
    if (!isEmail(email)) {
      json(response, 400, { error: "Informe um e-mail válido." });
      return;
    }
    if (passwordError) {
      json(response, 400, { error: passwordError });
      return;
    }
    if (store.users.some((user) => normalizeEmail(user.email) === email)) {
      json(response, 409, { error: "Este e-mail já possui conta. Use Entrar ou Esqueci minha senha." });
      return;
    }
    const user = {
      id: crypto.randomBytes(10).toString("hex"),
      name,
      email,
      password: hashPassword(password),
      role: "client",
      createdAt: new Date().toISOString()
    };
    store.users.push(user);
    const sessionId = createSession(store, user);
    await writeStore(store);
    json(response, 201, { user: publicUser(user) }, {
      "Set-Cookie": sessionCookie(sessionId)
    });
    return;
  }

  if (request.method === "POST" && url.pathname === "/api/forgot-password") {
    const body = await readJson(request);
    const store = auth.store;
    const email = normalizeEmail(body.email);
    const user = store.users.find((item) => normalizeEmail(item.email) === email);
    let resetUrl = null;
    if (user) {
      const token = crypto.randomBytes(24).toString("hex");
      store.resetTokens[token] = {
        userId: user.id,
        createdAt: new Date().toISOString(),
        expiresAt: new Date(Date.now() + 30 * 60 * 1000).toISOString()
      };
      resetUrl = publicResetUrl(token);
      await sendPasswordResetEmail(user.email, resetUrl);
      await writeStore(store);
    }
    const bodyOut = { message: "Se este e-mail estiver cadastrado, enviaremos um link para redefinir a senha." };
    if (resetUrl && !isSecureCookie) bodyOut.devResetUrl = resetUrl;
    json(response, 200, bodyOut);
    return;
  }

  if (request.method === "POST" && url.pathname === "/api/reset-password") {
    const body = await readJson(request);
    const store = auth.store;
    const token = String(body.token || "");
    const password = String(body.password || "");
    const passwordError = validatePassword(password);
    const reset = store.resetTokens[token];
    if (!reset || new Date(reset.expiresAt) < new Date()) {
      json(response, 400, { error: "Link de redefinição inválido ou expirado." });
      return;
    }
    if (passwordError) {
      json(response, 400, { error: passwordError });
      return;
    }
    const user = store.users.find((item) => item.id === reset.userId);
    if (!user) {
      json(response, 400, { error: "Conta não encontrada." });
      return;
    }
    user.password = hashPassword(password);
    delete store.resetTokens[token];
    removeUserSessions(store, user.id);
    const sessionId = createSession(store, user);
    await writeStore(store);
    json(response, 200, { user: publicUser(user), message: "Senha alterada com sucesso." }, {
      "Set-Cookie": sessionCookie(sessionId)
    });
    return;
  }

  if (request.method === "POST" && url.pathname === "/api/logout") {
    if (auth.sessionId) {
      delete auth.store.sessions[auth.sessionId];
      await writeStore(auth.store);
    }
    json(response, 200, { ok: true }, {
      "Set-Cookie": clearSessionCookie()
    });
    return;
  }

  if (request.method === "POST" && url.pathname === "/api/change-password") {
    if (!requireUser(auth, response)) return;
    const body = await readJson(request);
    const currentPassword = String(body.currentPassword || "");
    const nextPassword = String(body.nextPassword || "");
    const passwordError = validatePassword(nextPassword);
    if (!verifyPassword(auth.user, currentPassword)) {
      json(response, 401, { error: "Senha atual incorreta." });
      return;
    }
    if (passwordError) {
      json(response, 400, { error: passwordError });
      return;
    }
    auth.user.password = hashPassword(nextPassword);
    removeUserSessions(auth.store, auth.user.id);
    const sessionId = createSession(auth.store, auth.user);
    await writeStore(auth.store);
    json(response, 200, { message: "Senha alterada com sucesso." }, {
      "Set-Cookie": sessionCookie(sessionId)
    });
    return;
  }

  if (request.method === "GET" && url.pathname === "/api/me") {
    json(response, 200, { user: auth.user ? publicUser(auth.user) : null, branding: auth.store.branding, authRequired });
    return;
  }

  if (url.pathname === "/api/branding") {
    if (!requireUser(auth, response)) return;
    if (request.method === "GET") {
      json(response, 200, auth.store.branding);
      return;
    }
    if (request.method === "PUT") {
      const body = await readJson(request);
      auth.store.branding = {
        ...auth.store.branding,
        ...pick(body, ["productName", "firmName", "monogram", "primaryColor", "accentColor", "paperColor", "logoDataUrl", "retentionDays", "saveUploads", "privacyMode", "defaultModel"])
      };
      await writeStore(auth.store);
      json(response, 200, auth.store.branding);
      return;
    }
  }

  if (url.pathname === "/api/reports") {
    if (!requireUser(auth, response)) return;
    if (request.method === "GET") {
      json(response, 200, auth.store.reports
        .filter((report) => canAccessReport(auth.user, report))
        .map((report) => safeReport(report))
        .sort((a, b) => b.createdAt.localeCompare(a.createdAt)));
      return;
    }
    if (request.method === "POST") {
      const body = await readJson(request);
      const id = crypto.randomBytes(10).toString("hex");
      const rows = Array.isArray(body.rows) ? body.rows : [];
      const report = {
        id,
        ownerId: auth.user.id,
        clientName: String(body.clientName || "Cliente"),
        period: String(body.period || ""),
        fileName: String(body.fileName || "planilha"),
        model: body.model || auth.store.branding.defaultModel || "executivo",
        columnMap: body.columnMap || {},
        stats: body.stats || {},
        rows,
        createdAt: new Date().toISOString(),
        updatedAt: new Date().toISOString(),
        sharedToken: null,
        pdfPath: null
      };
      const shouldStoreRows = Boolean(auth.store.branding.saveUploads);
      const storedReport = shouldStoreRows ? report : { ...report, rows: [] };
      await writeJson(path.join(reportsDir, `${id}.json`), storedReport);
      auth.store.reports.unshift(safeReport(storedReport));
      await writeStore(auth.store);
      json(response, 201, safeReport(report, true));
      return;
    }
  }

  const reportMatch = url.pathname.match(/^\/api\/reports\/([^/]+)$/);
  if (reportMatch) {
    if (!requireUser(auth, response)) return;
    const report = await loadReport(reportMatch[1]);
    if (!report || !canAccessReport(auth.user, report)) {
      json(response, 404, { error: "Relatório não encontrado." });
      return;
    }
    if (request.method === "GET") {
      json(response, 200, report);
      return;
    }
    if (request.method === "DELETE") {
      await deleteReport(auth.store, report.id);
      json(response, 200, { ok: true });
      return;
    }
  }

  const shareMatch = url.pathname.match(/^\/api\/reports\/([^/]+)\/share$/);
  if (shareMatch && request.method === "POST") {
    if (!requireUser(auth, response)) return;
    const report = await loadReport(shareMatch[1]);
    if (!report || !canAccessReport(auth.user, report)) {
      json(response, 404, { error: "Relatório não encontrado." });
      return;
    }
    const token = report.sharedToken || crypto.randomBytes(16).toString("hex");
    report.sharedToken = token;
    report.updatedAt = new Date().toISOString();
    await saveReport(auth.store, report);
    json(response, 200, { url: `${baseUrl}/shared/${token}` });
    return;
  }

  const pdfMatch = url.pathname.match(/^\/api\/reports\/([^/]+)\/pdf$/);
  if (pdfMatch && request.method === "POST") {
    if (!requireUser(auth, response)) return;
    const report = await loadReport(pdfMatch[1]);
    if (!report || !canAccessReport(auth.user, report)) {
      json(response, 404, { error: "Relatório não encontrado." });
      return;
    }
    const pdfPath = await generatePdf(report.id);
    report.pdfPath = path.relative(root, pdfPath).replace(/\\/g, "/");
    report.updatedAt = new Date().toISOString();
    await saveReport(auth.store, report);
    json(response, 200, { url: `/download/${report.id}.pdf` });
    return;
  }

  const publicMatch = url.pathname.match(/^\/api\/public\/report\/([^/]+)$/);
  if (publicMatch && request.method === "GET") {
    const share = auth.store.reports.find((report) => report.sharedToken === publicMatch[1]);
    const report = share && await loadReport(share.id);
    if (!report) {
      json(response, 404, { error: "Relatório não encontrado." });
      return;
    }
    json(response, 200, { report, branding: auth.store.branding });
    return;
  }

  json(response, 404, { error: "Rota não encontrada." });
}

function publicUser(user) {
  return pick(user, ["id", "name", "email", "role"]);
}

function pick(object, keys) {
  return keys.reduce((result, key) => {
    if (Object.prototype.hasOwnProperty.call(object, key)) result[key] = object[key];
    return result;
  }, {});
}

async function loadReport(id) {
  try {
    return JSON.parse(await fsp.readFile(path.join(reportsDir, `${id}.json`), "utf8"));
  } catch {
    return null;
  }
}

async function saveReport(store, report) {
  await writeJson(path.join(reportsDir, `${report.id}.json`), report);
  const index = store.reports.findIndex((item) => item.id === report.id);
  if (index > -1) store.reports[index] = safeReport(report);
  else store.reports.unshift(safeReport(report));
  await writeStore(store);
}

async function deleteReport(store, id) {
  store.reports = store.reports.filter((report) => report.id !== id);
  await writeStore(store);
  await fsp.rm(path.join(reportsDir, `${id}.json`), { force: true });
  await fsp.rm(path.join(pdfDir, `${id}.pdf`), { force: true });
}

async function generatePdf(reportId) {
  const browser = findBrowser();
  if (!browser) throw new Error("Microsoft Edge ou Chrome não encontrado para gerar PDF no servidor.");

  const output = path.join(pdfDir, `${reportId}.pdf`);
  const userData = path.join(dataDir, `browser-${reportId}`);
  const token = crypto.randomBytes(18).toString("hex");
  printTokens.set(token, { reportId, expiresAt: Date.now() + 60 * 1000 });
  await fsp.rm(userData, { recursive: true, force: true });
  await fsp.mkdir(userData, { recursive: true });

  const args = [
    "--headless=new",
    "--disable-gpu",
    "--no-first-run",
    "--no-default-browser-check",
    `--user-data-dir=${userData}`,
    "--virtual-time-budget=12000",
    "--run-all-compositor-stages-before-draw",
    "--no-pdf-header-footer",
    `--print-to-pdf=${output}`,
    `${baseUrl}/print/${reportId}?token=${token}`
  ];

  await new Promise((resolve, reject) => {
    const child = spawn(browser, args, { windowsHide: true });
    let stderr = "";
    child.stderr.on("data", (data) => stderr += data.toString());
    child.on("error", reject);
    child.on("exit", (code) => code === 0 ? resolve() : reject(new Error(stderr || `Falha ao gerar PDF (${code}).`)));
  });

  const stat = await fsp.stat(output);
  if (!stat.size) throw new Error("O PDF foi gerado vazio.");
  printTokens.delete(token);
  await fsp.rm(userData, { recursive: true, force: true });
  return output;
}

function findBrowser() {
  const candidates = [
    "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
    "C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe",
    "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
    "C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe"
  ];
  return candidates.find((item) => fs.existsSync(item));
}

async function serveFile(request, response, url) {
  if (url.pathname.startsWith("/download/")) {
    const reportId = path.basename(url.pathname, ".pdf");
    const auth = await currentUser(request);
    const report = await loadReport(reportId);
    if (!report || !canAccessReport(auth.user, report)) return send(response, 404, "Not found");
    const file = path.resolve(pdfDir, `${reportId}.pdf`);
    if (!file.startsWith(pdfDir)) return send(response, 403, "Forbidden");
    return sendDiskFile(response, file, { "Content-Disposition": `attachment; filename="${path.basename(file)}"` });
  }

  if (url.pathname.startsWith("/print/")) {
    const reportId = path.basename(url.pathname);
    const token = url.searchParams.get("token");
    const printAccess = token && printTokens.get(token);
    if (printAccess && printAccess.reportId === reportId && printAccess.expiresAt > Date.now()) {
      return servePrintPage(response, reportId, { id: "__internal__", role: "admin" });
    }
    const auth = await currentUser(request);
    return servePrintPage(response, reportId, auth.user);
  }

  if (url.pathname.startsWith("/shared/")) {
    return sendDiskFile(response, path.join(root, "pdf-rd.html"));
  }

  if (url.pathname.startsWith("/reset/")) {
    return sendDiskFile(response, path.join(root, "pdf-rd.html"));
  }

  if (url.pathname === "/privacidade") return send(response, 200, legalPage("Privacidade e LGPD", privacyText()), { "Content-Type": "text/html; charset=utf-8" });
  if (url.pathname === "/termos") return send(response, 200, legalPage("Termos de uso", termsText()), { "Content-Type": "text/html; charset=utf-8" });

  let urlPath = decodeURIComponent(url.pathname);
  if (urlPath === "/" || urlPath === "") urlPath = "/pdf-rd.html";
  if (urlPath.startsWith("/data/") || urlPath.includes("/.") || urlPath === "/package.json") {
    return send(response, 403, "Forbidden");
  }
  const file = path.resolve(root, `.${urlPath}`);
  if (!file.startsWith(root)) return send(response, 403, "Forbidden");
  return sendDiskFile(response, file);
}

async function sendDiskFile(response, file, headers = {}) {
  try {
    const data = await fsp.readFile(file);
    send(response, 200, data, {
      "Content-Type": types[path.extname(file).toLowerCase()] || "application/octet-stream",
      ...headers
    });
  } catch {
    send(response, 404, "Not found");
  }
}

async function servePrintPage(response, reportId, user) {
  const store = await readStore();
  const report = await loadReport(reportId);
  if (!report || !canAccessReport(user, report)) return send(response, 404, "Relatório não encontrado.");
  const html = await fsp.readFile(path.join(root, "pdf-rd.html"), "utf8");
  const script = `<script>window.PDFRD_PRINT_MODE=true;window.PDFRD_BOOT=${JSON.stringify({ report, branding: store.branding })};</script>`;
  send(response, 200, html.replace("</head>", `${script}</head>`), { "Content-Type": "text/html; charset=utf-8" });
}

function legalPage(title, body) {
  return `<!doctype html><html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${title} | PDF.RD</title><style>body{margin:0;background:#f5f1e8;color:#151515;font-family:Segoe UI,Arial,sans-serif}.page{max-width:900px;margin:0 auto;padding:46px 24px;line-height:1.65}a{color:#111}h1{font-size:36px}section{padding:20px 0;border-top:1px solid #ded6c8}</style></head><body><main class="page"><a href="/">PDF.RD</a><h1>${title}</h1>${body}</main></body></html>`;
}

function privacyText() {
  return `<section><h2>Finalidade</h2><p>O PDF.RD trata planilhas enviadas pelo usuário para organizar informações comerciais e gerar relatórios em PDF. O tratamento deve ser limitado a essa finalidade.</p></section><section><h2>Dados tratados</h2><p>As planilhas podem conter nome, e-mail, telefone, empresa, origem do lead, status comercial, valores, observações e outros campos criados pelo usuário. Evite enviar dados que não sejam necessários para o relatório.</p></section><section><h2>Armazenamento e retenção</h2><p>Por padrão, a versão hospedada deve ser configurada para não salvar a base completa no servidor. Quando o histórico estiver habilitado, os relatórios podem ser excluídos pelo administrador e também seguem o prazo de retenção configurado no painel.</p></section><section><h2>Compartilhamento</h2><p>Links públicos de relatório devem ser criados apenas quando houver autorização para compartilhar os dados. Recomenda-se ocultar contatos antes de compartilhar relatórios com terceiros.</p></section><section><h2>Direitos e contato</h2><p>Solicitações de acesso, correção ou exclusão de dados devem ser direcionadas ao responsável pelo atendimento do serviço. Antes de uso comercial amplo, revise esta política com assessoria jurídica.</p></section>`;
}

function termsText() {
  return `<section><h2>Uso permitido</h2><p>O usuário é responsável pelos dados enviados ao PDF.RD e deve possuir autorização, contrato ou outra base adequada para tratá-los.</p></section><section><h2>Conferência humana</h2><p>O sistema organiza informações, calcula indicadores e gera relatórios, mas não substitui a revisão humana da planilha, do mapeamento das colunas e do PDF final.</p></section><section><h2>Segurança</h2><p>Contas, senhas, links compartilháveis e arquivos exportados devem ser usados com cautela. Não compartilhe acesso administrativo com terceiros sem necessidade.</p></section><section><h2>Publicação</h2><p>Para operação comercial, use HTTPS, senha forte, variáveis de ambiente, política de retenção, backups protegidos e controle de acesso compatível com os dados tratados.</p></section>`;
}

async function cleanupExpiredReports() {
  const store = await readStore();
  const retentionDays = Math.max(1, Number(store.branding.retentionDays || 30));
  const cutoff = Date.now() - retentionDays * 24 * 60 * 60 * 1000;
  const keep = [];
  for (const report of store.reports) {
    const createdAt = new Date(report.createdAt || report.updatedAt || 0).getTime();
    if (createdAt && createdAt < cutoff) {
      await fsp.rm(path.join(reportsDir, `${report.id}.json`), { force: true });
      await fsp.rm(path.join(pdfDir, `${report.id}.pdf`), { force: true });
    } else {
      keep.push(report);
    }
  }
  if (keep.length !== store.reports.length) {
    store.reports = keep;
    await writeStore(store);
  }
}

function validateRuntimeConfig() {
  const publicHost = host === "0.0.0.0" || host === "::";
  if (authRequired && publicHost && !process.env.PDFRD_ADMIN_PASSWORD) {
    throw new Error("Defina PDFRD_ADMIN_PASSWORD antes de expor o servidor publicamente.");
  }
  if (publicHost && !baseUrl.startsWith("https://")) {
    console.warn("PUBLIC_BASE_URL não está em HTTPS. Use HTTPS antes de atender clientes.");
  }
}

validateRuntimeConfig();

http.createServer(async (request, response) => {
  try {
    const url = new URL(request.url, baseUrl);
    if (request.method === "GET" && url.pathname === "/health") return json(response, 200, { ok: true });
    if (url.pathname.startsWith("/api/")) return await handleApi(request, response, url);
    return await serveFile(request, response, url);
  } catch (error) {
    console.error(error);
    json(response, 500, { error: error.message || "Erro interno." });
  }
}).listen(port, host, async () => {
  await ensureStore();
  await cleanupExpiredReports();
  console.log(`PDF.RD rodando em ${baseUrl}`);
  console.log(`Servidor escutando em ${host}:${port}`);
  if (!process.env.PDFRD_ADMIN_PASSWORD) {
    console.warn("Defina PDFRD_ADMIN_EMAIL e PDFRD_ADMIN_PASSWORD antes de hospedar.");
  }
});
