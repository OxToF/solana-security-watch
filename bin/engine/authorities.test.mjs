// node --test bin/engine/authorities.test.mjs
// Config authorities against a fake RPC: IDL decoding (legacy and 0.30 formats), field offsets
// past fixed and variable fields, classification, the many-accounts cut-off, and key exposure.
import { test } from "node:test";
import assert from "node:assert/strict";
import { deflateSync } from "node:zlib";
import { createHash } from "node:crypto";
import { anchorIdlAddress, b58decode, b58encode, findProgramAddress } from "./program.mjs";
import { authorityFields, configAccountTypes, decodeIdlAccount, inspectConfigAuthorities, keyExposure, classifyKey } from "./authorities.mjs";

const PROGRAM = "DgD37Vjs8ozzBwZnfsNEDQNw1SEsgBTr2TXfBdsrgXpe";
const WALLET = "7yMnWMrxzZ3YCtWXRsZEhAFwexHoJzBJy8RgN7Lhvy1P"; // on the curve: a keypair
const PDA = findProgramAddress([Buffer.from("vault")], PROGRAM); // off the curve
const SYSTEM = "11111111111111111111111111111111";
const b64 = (b) => [Buffer.from(b).toString("base64"), "base64"];

// ProtocolState { authority, bump: u8, name: String, admin } — `admin` sits after a String,
// so its offset is unknown and it must NOT be read.
// Config { flags: [u8; 3], fee_authority, kind: Kind (unit enum), pause_authority, owner }
const IDL_030 = {
  address: PROGRAM, metadata: { name: "demo" },
  accounts: [
    { name: "ProtocolState", discriminator: [1, 2, 3, 4, 5, 6, 7, 8] },
    { name: "Config", discriminator: [9, 9, 9, 9, 9, 9, 9, 9] },
    { name: "UserPosition", discriminator: [7, 7, 7, 7, 7, 7, 7, 7] },
  ],
  types: [
    { name: "ProtocolState", type: { kind: "struct", fields: [
      { name: "authority", type: "pubkey" }, { name: "bump", type: "u8" }, { name: "name", type: "string" }, { name: "admin", type: "pubkey" },
    ] } },
    { name: "Kind", type: { kind: "enum", variants: [{ name: "A" }, { name: "B" }] } },
    { name: "Config", type: { kind: "struct", fields: [
      { name: "flags", type: { array: ["u8", 3] } }, { name: "fee_authority", type: "pubkey" }, { name: "kind", type: { defined: { name: "Kind" } } },
      { name: "pause_authority", type: "pubkey" }, { name: "owner", type: "pubkey" },
    ] } },
    { name: "UserPosition", type: { kind: "struct", fields: [{ name: "user", type: "pubkey" }, { name: "keeper", type: "pubkey" }] } },
  ],
};

function idlAccount(idl, authority = WALLET) {
  const z = deflateSync(Buffer.from(JSON.stringify(idl)));
  const d = Buffer.alloc(44 + z.length);
  Buffer.from(b58decode(authority)).copy(d, 8);
  d.writeUInt32LE(z.length, 40); z.copy(d, 44);
  return d;
}
const account = (disc, parts) => Buffer.concat([Buffer.from(disc), ...parts.map((p) => (typeof p === "string" ? Buffer.from(b58decode(p)) : Buffer.from(p)))]);

function fakeRpc(accountsByDisc, { idl = IDL_030, failGpa = false } = {}) {
  const calls = [];
  const rpc = async (method, params) => {
    calls.push([method, params]);
    if (method === "getAccountInfo") {
      if (params[0] === anchorIdlAddress(PROGRAM) && idl) return { value: { owner: PROGRAM, data: b64(idlAccount(idl)) } };
      return { value: null };
    }
    if (method === "getProgramAccounts") {
      if (failGpa) throw new Error("excluded from account secondary indexes");
      const disc = params[1].filters[0].memcmp.bytes;
      const len = params[1].dataSlice.length;
      return (accountsByDisc[disc] || []).map((d, i) => ({ pubkey: `Acct${i}${disc.slice(0, 4)}`, account: { data: b64(Buffer.from(d).subarray(0, len)) } }));
    }
    throw new Error(`unexpected ${method}`);
  };
  return { rpc, calls };
}

test("IDL account round trip", () => {
  const d = decodeIdlAccount(idlAccount(IDL_030));
  assert.equal(d.authority, WALLET);
  assert.equal(d.idl.metadata.name, "demo");
});

test("offsets: fixed fields counted, the walk stops at the first variable one, per-user names ignored", () => {
  const types = configAccountTypes(IDL_030);
  const ps = types.find((t) => t.name === "ProtocolState");
  assert.deepEqual(ps.fields, [{ field: "authority", offset: 8 }]); // admin follows a String: not read
  const cfg = types.find((t) => t.name === "Config");
  assert.deepEqual(cfg.fields, [{ field: "fee_authority", offset: 11 }, { field: "pause_authority", offset: 44 }]); // owner is not a role
  const up = types.find((t) => t.name === "UserPosition");
  assert.deepEqual(up.fields, [{ field: "keeper", offset: 40 }]);
});

test("legacy IDL format: type inline, discriminator from the account name", () => {
  const legacy = { name: "old", accounts: [{ name: "Global", type: { kind: "struct", fields: [{ name: "bump", type: "u8" }, { name: "admin", type: "publicKey" }] } }], types: [] };
  const [t] = configAccountTypes(legacy);
  assert.equal(t.name, "Global");
  assert.deepEqual(t.fields, [{ field: "admin", offset: 9 }]);
  assert.deepEqual([...t.discriminator], [...createHash("sha256").update("account:Global").digest().subarray(0, 8)]);
});

test("classification: one key, a PDA, unset", () => {
  assert.equal(classifyKey(WALLET).kind, "single-key");
  assert.equal(classifyKey(PDA).kind, "program-controlled");
  assert.equal(classifyKey(SYSTEM).kind, "unset");
});

test("reads the live values and flags a single-key role", async () => {
  const D = (a) => b58encode(Uint8Array.from(a));
  const { rpc } = fakeRpc({
    [D([1, 2, 3, 4, 5, 6, 7, 8])]: [account([1, 2, 3, 4, 5, 6, 7, 8], [WALLET, [1], [0, 0, 0, 0]])],
    [D([9, 9, 9, 9, 9, 9, 9, 9])]: [account([9, 9, 9, 9, 9, 9, 9, 9], [[0, 0, 0], PDA, [1], SYSTEM, WALLET])],
  });
  const r = await inspectConfigAuthorities(PROGRAM, { rpc });
  const by = Object.fromEntries(r.authorities.map((x) => [`${x.accountType}.${x.field}`, x.kind]));
  assert.deepEqual(by, { "ProtocolState.authority": "single-key", "Config.fee_authority": "program-controlled", "Config.pause_authority": "unset" });
  assert.deepEqual(r.flags.map((f) => f.id), ["config-single-key"]);
  assert.equal(r.idlAuthority.kind, "single-key");
});

test("many accounts of one type: summarised, not flagged", async () => {
  const D = (a) => b58encode(Uint8Array.from(a));
  const many = Array.from({ length: 30 }, () => account([7, 7, 7, 7, 7, 7, 7, 7], [WALLET, WALLET]));
  const { rpc } = fakeRpc({ [D([7, 7, 7, 7, 7, 7, 7, 7])]: many });
  const r = await inspectConfigAuthorities(PROGRAM, { rpc });
  assert.equal(r.authorities.length, 0);
  assert.equal(r.flags.length, 0);
  const s = r.skipped.find((x) => x.accountType === "UserPosition");
  assert.equal(s.accounts, 30);
  assert.equal(s.spread[0].distinct, 1);
});

test("no IDL on chain: says so, reads nothing", async () => {
  const { rpc, calls } = fakeRpc({}, { idl: null });
  const r = await inspectConfigAuthorities(PROGRAM, { rpc });
  assert.equal(r.flags.length, 0);
  assert.match(r.note, /No Anchor IDL/);
  assert.equal(calls.filter(([m]) => m === "getProgramAccounts").length, 0);
});

test("an RPC that refuses getProgramAccounts: reported per type, never thrown", async () => {
  const { rpc } = fakeRpc({}, { failGpa: true });
  const r = await inspectConfigAuthorities(PROGRAM, { rpc });
  assert.equal(r.skipped.length, 3);
  assert.match(r.skipped[0].reason, /not enumerable/);
});

test("key exposure: one entry per key, every role it holds; PDAs and unset roles excluded", () => {
  const e = keyExposure({ kind: "single-key", address: WALLET }, {
    authorities: [
      { kind: "single-key", address: WALLET, accountType: "ProtocolState", field: "authority" },
      { kind: "program-controlled", address: PDA, accountType: "Config", field: "fee_authority" },
      { kind: "unset", address: SYSTEM, accountType: "Config", field: "pause_authority" },
    ],
    idlAuthority: null,
  });
  assert.equal(e.keys.length, 1);
  assert.deepEqual(e.keys[0].roles, ["upgrade authority", "ProtocolState.authority"]);
  assert.match(e.text, /quantum/);
  assert.match(keyExposure({ kind: "none" }, null).text, /No single key/);
});

test("an IDL-only key is listed apart, never counted as acting (Orca's case)", () => {
  const e = keyExposure({ kind: "squads-v4", address: PDA }, { authorities: [], idlAuthority: { address: WALLET, kind: "single-key" } });
  assert.equal(e.keys.length, 0);
  assert.deepEqual(e.idlOnly, [WALLET]);
  assert.match(e.text, /^No single key can act/);
  assert.match(e.text, /only edit the published interface/);
  // The same key holding a real role too is counted, with both roles named.
  const both = keyExposure({ kind: "single-key", address: WALLET }, { authorities: [], idlAuthority: { address: WALLET, kind: "single-key" } });
  assert.deepEqual(both.keys, [{ address: WALLET, roles: ["upgrade authority", "IDL authority"] }]);
  assert.deepEqual(both.idlOnly, []);
});
