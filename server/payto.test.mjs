// node --test server/payto.test.mjs
// X402_PAY_TO moves the agent (x402) payments to another wallet, a token vault say,
// while the web checkout keeps paying MERCHANT_WALLET.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createServer } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { decodeHeader, SOLANA_MAINNET } from "./x402.mjs";
import { USDC_MINT } from "./verify.mjs";

const MERCHANT = "7yMnWMrxzZ3YCtWXRsZEhAFwexHoJzBJy8RgN7Lhvy1P";
const VAULT = "CjNFTjvBhbJJd2B5ePPMHRLx1ELZpa8dwQgGL727eKww";
let srv, fac, base;

before(async () => {
  fac = createServer((req, res) => {
    res.writeHead(200, { "content-type": "application/json" });
    if (req.url === "/supported") return res.end(JSON.stringify({ kinds: [{ x402Version: 2, scheme: "exact", network: SOLANA_MAINNET, extra: { feePayer: MERCHANT } }], extensions: ["bazaar"] }));
    res.end("{}");
  });
  await new Promise((r) => fac.listen(0, r));
  const port = 20000 + Math.floor(Math.random() * 20000);
  base = `http://127.0.0.1:${port}`;
  const dir = mkdtempSync(join(tmpdir(), "ssw-payto-test-"));
  srv = spawn(process.execPath, [join(dirname(fileURLToPath(import.meta.url)), "index.mjs")], {
    env: {
      ...process.env,
      PORT: String(port),
      JOBS_FILE: join(dir, "jobs.json"),
      DELIVERIES_DIR: join(dir, "deliveries"),
      MERCHANT_WALLET: MERCHANT,
      X402_PAY_TO: VAULT,
      SOLANA_RPC_URL: "http://127.0.0.1:1",
      FACILITATOR_URL: `http://127.0.0.1:${fac.address().port}`,
      PUBLIC_BASE_URL: base,
      RESEND_API_KEY: "",
      PAY_WATCH_MS: "3600000",
    },
    stdio: "ignore",
  });
  for (let i = 0; i < 50; i++) {
    try { if ((await fetch(`${base}/health`)).ok) return; } catch {}
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error("server did not start");
});

after(() => { srv?.kill(); fac?.close(); });

test("x402 terms pay X402_PAY_TO", async () => {
  for (const path of ["/agent/check", "/agent/program", "/agent/scan"]) {
    const r = await fetch(`${base}${path}`);
    assert.equal(r.status, 402, path);
    const req = decodeHeader(r.headers.get("payment-required")).accepts[0];
    assert.equal(req.payTo, VAULT, path);
    assert.equal(req.asset, USDC_MINT, path);
    assert.equal(req.network, SOLANA_MAINNET, path);
  }
  const check = decodeHeader((await fetch(`${base}/agent/check`)).headers.get("payment-required")).accepts[0];
  assert.equal(check.amount, "10000"); // $0.01 in USDC base units

  const scan = await (await fetch(`${base}/agent/scan`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ repo: "https://github.com/OxToF/solana-security-watch" }) })).json();
  assert.equal(scan.accepts[0].payTo, VAULT);
  assert.match(scan.howToPay, new RegExp(VAULT));

  const skill = await (await fetch(`${base}/skill.md`)).text();
  assert.match(skill, new RegExp(VAULT));
});

test("the web checkout still pays MERCHANT_WALLET", async () => {
  const r = await fetch(`${base}/program/order`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ programId: VAULT }) });
  const order = await r.json();
  assert.equal(order.payTo, MERCHANT);
});
