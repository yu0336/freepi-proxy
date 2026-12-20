// Public gateway for freepi-proxy on hosted platforms (e.g. Cloady).
// The upstream app only listens on 127.0.0.1 and has no access-key check,
// so this gateway listens on 0.0.0.0:$PORT, enforces an access key on
// every route, and reverse-proxies to the upstream on a loopback port.
// Auth: Authorization: Bearer <key> | x-api-key: <key> | cookie session
// (dashboard login form at /__login). Key comes from ACCESS_KEY env.
import http from "node:http";
import net from "node:net";
import { spawn } from "node:child_process";
import { createHash, timingSafeEqual } from "node:crypto";
import { mkdirSync } from "node:fs";
import { join } from "node:path";

const KEY = process.env.ACCESS_KEY || process.env.FREEPI_PROXY_ACCESS_KEY || "";
if (KEY.length < 16) {
  console.error("[gateway] ACCESS_KEY env (min 16 chars) is required; refusing to start unauthenticated.");
  process.exit(1);
}
const PUBLIC_PORT = Number(process.env.PORT || 8080);
const INTERNAL_PORT = PUBLIC_PORT === 18452 ? 18453 : 18452;
const SESSION = createHash("sha256").update("freepi-session:" + KEY).digest("hex");

function sha(s) { return createHash("sha256").update(String(s)).digest(); }
function keyOk(candidate) {
  return !!candidate && timingSafeEqual(sha(candidate), sha(KEY));
}
function isAuthed(req) {
  const auth = req.headers.authorization || "";
  if (auth.toLowerCase().startsWith("bearer ") && keyOk(auth.slice(7).trim())) return true;
  if (keyOk(req.headers["x-api-key"])) return true;
  const cookie = req.headers.cookie || "";
  for (const part of cookie.split(";")) {
    const [name, ...rest] = part.trim().split("=");
    if (name === "freepi_access" && rest.join("=") === SESSION) return true;
  }
  return false;
}

const LOGIN_PAGE = `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>freepi-proxy 登录</title><style>
body{font-family:system-ui,sans-serif;background:#0b0e14;color:#e6e6e6;display:grid;place-items:center;min-height:100vh;margin:0}
form{background:#151a24;padding:2rem;border-radius:12px;width:min(92vw,360px);box-sizing:border-box}
h1{font-size:1.1rem;margin:0 0 1rem}input{width:100%;padding:.7rem;border-radius:8px;border:1px solid #333;background:#0b0e14;color:#fff;box-sizing:border-box}
button{width:100%;margin-top:.8rem;padding:.7rem;border:0;border-radius:8px;background:#2f81f7;color:#fff;cursor:pointer}
p{color:#f0883e;font-size:.9rem}</style></head><body>
<form method="post" action="/__login"><h1>freepi-proxy 访问密钥</h1>
<!--ERR--><input type="password" name="key" placeholder="Access key" autocomplete="current-password" autofocus required>
<button type="submit">进入仪表盘</button></form></body></html>`;

function sendLogin(req, res, status, err) {
  const body = LOGIN_PAGE.replace("<!--ERR-->", err ? "<p>密钥不正确</p>" : "");
  res.writeHead(status, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" });
  res.end(req.method === "HEAD" ? undefined : body);
}
function send401(req, res) {
  const accept = req.headers.accept || "";
  if ((req.method === "GET" || req.method === "HEAD") && accept.includes("text/html")) {
    return sendLogin(req, res, 401, false);
  }
  res.writeHead(401, {
    "content-type": "application/json",
    "www-authenticate": "Bearer",
    "cache-control": "no-store",
  });
  res.end(JSON.stringify({ error: { message: "unauthorized: access key required", type: "unauthorized" } }));
}

// --- start upstream (loopback only, as designed) ---
const homeDir = join(process.cwd(), ".home");
try { mkdirSync(homeDir, { recursive: true }); } catch {}
const childEnv = { ...process.env };
delete childEnv.PORT;
delete childEnv.ACCESS_KEY;
delete childEnv.FREEPI_PROXY_ACCESS_KEY;
childEnv.FREEPI_PROXY_PORT = String(INTERNAL_PORT);
childEnv.HOME = homeDir;
const child = spawn(process.execPath, ["src/main.ts"], {
  cwd: process.cwd(),
  env: childEnv,
  stdio: "inherit",
});
child.on("exit", (code, signal) => {
  console.error(`[gateway] upstream exited code=${code} signal=${signal}`);
  process.exit(code ?? 1);
});
for (const sig of ["SIGTERM", "SIGINT"]) {
  process.on(sig, () => { try { child.kill(sig); } catch {} setTimeout(() => process.exit(0), 3000).unref(); });
}

function proxy(req, res) {
  const headers = { ...req.headers };
  delete headers.authorization;
  delete headers["x-api-key"];
  delete headers.cookie;
  headers.host = `127.0.0.1:${INTERNAL_PORT}`;
  headers["x-forwarded-for"] = req.socket.remoteAddress || "";
  headers["x-forwarded-proto"] = req.headers["x-forwarded-proto"] || "https";
  if (req.headers.host) headers["x-forwarded-host"] = req.headers.host;
  const up = http.request(
    { host: "127.0.0.1", port: INTERNAL_PORT, method: req.method, path: req.url, headers },
    (upRes) => {
      res.writeHead(upRes.statusCode || 502, upRes.headers);
      upRes.pipe(res);
    },
  );
  up.on("error", (e) => {
    if (!res.headersSent) {
      res.writeHead(502, { "content-type": "application/json", "retry-after": "3" });
    }
    res.end(JSON.stringify({ error: { message: "upstream not ready: " + e.code, type: "bad_gateway" } }));
  });
  req.on("aborted", () => up.destroy());
  req.pipe(up);
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url || "/", "http://gateway");
  if (url.pathname === "/__login") {
    if (req.method === "GET") return sendLogin(req, res, 200, false);
    if (req.method === "POST") {
      let body = "";
      req.on("data", (c) => { body += c; if (body.length > 8192) req.destroy(); });
      req.on("end", () => {
        const key = new URLSearchParams(body).get("key") || "";
        if (!keyOk(key)) return sendLogin(req, res, 401, true);
        const secure = (req.headers["x-forwarded-proto"] || "") === "https" ? "; Secure" : "";
        res.writeHead(303, {
          location: "/",
          "set-cookie": `freepi_access=${SESSION}; HttpOnly; SameSite=Lax; Path=/; Max-Age=2592000${secure}`,
          "cache-control": "no-store",
        });
        res.end();
      });
      return;
    }
  }
  if (url.pathname === "/__logout") {
    res.writeHead(303, {
      location: "/__login",
      "set-cookie": "freepi_access=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0",
    });
    return res.end();
  }
  if (!isAuthed(req)) return send401(req, res);
  proxy(req, res);
});

server.on("upgrade", (req, socket, head) => {
  if (!isAuthed(req)) {
    socket.write("HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n");
    return socket.destroy();
  }
  const up = net.connect(INTERNAL_PORT, "127.0.0.1", () => {
    const headers = { ...req.headers, host: `127.0.0.1:${INTERNAL_PORT}` };
    delete headers.authorization; delete headers["x-api-key"]; delete headers.cookie;
    let raw = `${req.method} ${req.url} HTTP/1.1\r\n`;
    for (const [k, v] of Object.entries(headers)) raw += `${k}: ${v}\r\n`;
    up.write(raw + "\r\n");
    if (head && head.length) up.write(head);
    up.pipe(socket); socket.pipe(up);
  });
  up.on("error", () => socket.destroy());
  socket.on("error", () => up.destroy());
});

server.listen(PUBLIC_PORT, "0.0.0.0", () => {
  console.log(`[gateway] listening on 0.0.0.0:${PUBLIC_PORT}, upstream 127.0.0.1:${INTERNAL_PORT}, access key required`);
});
