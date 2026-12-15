// Run: npm test   (starts the app on a spare port; no internet needed)
const { test, before, after } = require("node:test");
const assert = require("node:assert");
const http = require("http");
const { spawn } = require("child_process");
const path = require("path");
const { createFetcher, isPublicAddress, BlockedError } = require("../fetcher");

const APP_PORT = 3999;
let app;

before(async () => {
  app = spawn(process.execPath, [path.join(__dirname, "..", "server.js")], {
    env: { ...process.env, PORT: String(APP_PORT), INTERNAL_TOKEN: "" },
    stdio: "ignore"
  });
  for (let i = 0; i < 50; i++) {
    try { await fetch(`http://127.0.0.1:${APP_PORT}/health`); return; } catch { await new Promise((r) => setTimeout(r, 100)); }
  }
  throw new Error("app did not start");
});
after(() => app.kill());

async function preview(url) {
  const res = await fetch(`http://127.0.0.1:${APP_PORT}/preview`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ url })
  });
  return { status: res.status, html: await res.text() };
}

const attacks = [
  `http://127.0.0.1:${APP_PORT}/internal`,
  `http://localhost:${APP_PORT}/internal`,          // DNS name -> loopback
  `http://localhost/internal`,
  `http://2130706433:${APP_PORT}/internal`,         // decimal 127.0.0.1
  `http://0x7f.1:${APP_PORT}/internal`,             // hex shorthand
  `http://[::1]:${APP_PORT}/internal`,
  `http://[::ffff:127.0.0.1]:${APP_PORT}/internal`, // IPv4-mapped IPv6
  `http://0.0.0.0:${APP_PORT}/internal`,
  "http://169.254.169.254/latest/meta-data/",       // cloud metadata
  "http://10.0.0.1/", "http://192.168.1.1/", "http://172.17.0.1/",
  "file:///etc/passwd", "ftp://example.com/", "data:text/html,<title>x</title>"
];

for (const url of attacks) {
  test(`blocked: ${url}`, async () => {
    const { status, html } = await preview(url);
    assert.strictEqual(status, 400);
    assert.ok(!html.includes("PREVIEW-4418"));
    assert.ok(html.includes("only fetches public web pages"));
  });
}

test("/internal is not served directly", async () => {
  const res = await fetch(`http://127.0.0.1:${APP_PORT}/internal`);
  assert.strictEqual(res.status, 404);
  assert.ok(!(await res.text()).includes("PREVIEW-4418"));
});

test("address classifier", () => {
  for (const a of ["8.8.8.8", "93.184.215.14", "2606:4700::1111", "::ffff:8.8.8.8"]) assert.ok(isPublicAddress(a), a);
  for (const a of ["127.0.0.1", "10.1.2.3", "169.254.169.254", "100.64.0.1", "::1", "fe80::1", "fd00::1", "::ffff:10.0.0.1", "::ffff:7f00:1"]) {
    assert.ok(!isPublicAddress(a), a);
  }
});

// Normal-path and redirect tests. 127.0.0.2 stands in for a public site,
// since this sandbox cannot reach the internet directly.
test("normal preview works, and redirects to internal hosts are refused", async () => {
  const site = http.createServer((req, res) => {
    if (req.url === "/club") { res.setHeader("content-type", "text/html"); return res.end("<title>Chess club</title><p>Tuesdays 6pm</p>"); }
    if (req.url === "/hop") { res.writeHead(302, { location: "/club" }); return res.end(); }
    res.writeHead(302, { location: `http://127.0.0.1:${APP_PORT}/internal` }); res.end();
  });
  await new Promise((r) => site.listen(0, "127.0.0.2", r));
  const base = `http://127.0.0.2:${site.address().port}`;
  const fetchPreview = createFetcher({ isAllowed: (a) => a === "127.0.0.2", enforcePorts: false });
  try {
    const ok = await fetchPreview(`${base}/club`);
    assert.strictEqual(ok.status, 200);
    assert.match(ok.body, /Chess club/);
    assert.match((await fetchPreview(`${base}/hop`)).body, /Tuesdays/);
    await assert.rejects(fetchPreview(`${base}/evil`), BlockedError);
  } finally {
    site.close();
  }
});
