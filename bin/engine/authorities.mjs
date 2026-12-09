// Config authorities: the keys a program keeps in its own state accounts.
//
// The upgrade authority (program.mjs) says who can replace the code. It is not the only key
// that can hurt users: most programs also store an `authority`, `admin`, `fee_authority`… in a
// config account, and that key can pause, re-point fees, change limits or drain what the code
// allows it to — with no upgrade at all. This module finds those fields from the program's
// on-chain Anchor IDL, reads the live values, and classifies each address the same way the
// upgrade authority is classified: one key, a program-derived address (multisig, DAO), or unset.
//
// Every key that signs is an ed25519 key. `keyExposure` lists them, because they are what a
// key compromise (stolen laptop today, a quantum computer running Shor some day) would reach;
// a PDA or an immutable program has no private key to take.
import { inflateSync } from "node:zlib";
import { createHash } from "node:crypto";
import { anchorIdlAddress, b58decode, b58encode, isOnCurve } from "./program.mjs";

const SYSTEM = "11111111111111111111111111111111";
// Fields whose value is a key that governs the program, not a user's own position.
const AUTHORITY_FIELD = /(^|_)(authority|admin|admins|governance|governor|operator|keeper|manager|guardian|pauser|crank|signer|council|upgrader|multisig|owner_authority)$/i;
const MAX_ACCOUNTS_PER_TYPE = 20; // more than this is per-user state, not config
const MAX_TYPES = 12;

const snake = (s) => s.replace(/([a-z0-9])([A-Z])/g, "$1_$2").toLowerCase();

// --- the IDL account ---------------------------------------------------------------
// Layout (Anchor): 8 discriminator, 32 authority, 4 length, zlib(JSON).
export function decodeIdlAccount(data) {
  const b = Buffer.from(data);
  if (b.length < 44) return null;
  const authority = b58encode(b.subarray(8, 40));
  const len = b.readUInt32LE(40);
  if (44 + len > b.length) return null;
  try { return { authority, idl: JSON.parse(inflateSync(b.subarray(44, 44 + len)).toString("utf8")) }; } catch { return null; }
}

// --- Borsh layout of an account, as far as fixed-size fields go --------------------
// Returns null for a variable-size type (Vec, String, Option, data-carrying enum): every
// field after it has no fixed offset, so the walk stops there.
function fixedSize(ty, types, depth = 0) {
  if (depth > 8) return null;
  if (typeof ty === "string") {
    return { bool: 1, u8: 1, i8: 1, u16: 2, i16: 2, u32: 4, i32: 4, f32: 4, u64: 8, i64: 8, f64: 8, u128: 16, i128: 16, u256: 32, i256: 32, publicKey: 32, pubkey: 32 }[ty] ?? null;
  }
  if (ty.array) { const s = fixedSize(ty.array[0], types, depth + 1); return s == null ? null : s * ty.array[1]; }
  if (ty.defined) {
    const name = typeof ty.defined === "string" ? ty.defined : ty.defined.name;
    const def = types.get(name);
    if (!def) return null;
    if (def.type.kind === "struct") {
      let n = 0;
      for (const f of def.type.fields || []) { const s = fixedSize(f.type ?? f, types, depth + 1); if (s == null) return null; n += s; }
      return n;
    }
    if (def.type.kind === "enum") return (def.type.variants || []).every((v) => !v.fields || !v.fields.length) ? 1 : null;
    return null;
  }
  return null; // option, vec, string, bytes, coption, generics
}

const isKey = (ty) => ty === "publicKey" || ty === "pubkey";

// Authority fields of one account type with their byte offsets (after the 8-byte discriminator).
export function authorityFields(fields, types) {
  const out = [];
  let off = 8;
  for (const f of fields || []) {
    const ty = f.type;
    if (isKey(ty) && AUTHORITY_FIELD.test(snake(f.name))) out.push({ field: snake(f.name), offset: off });
    const s = fixedSize(ty, types);
    if (s == null) break;
    off += s;
  }
  return out;
}

// Account types of an IDL (legacy and 0.30+ formats) with their discriminators and authority fields.
export function configAccountTypes(idl) {
  const types = new Map((idl.types || []).map((t) => [t.name, t]));
  const out = [];
  for (const acc of idl.accounts || []) {
    const def = acc.type ? acc : types.get(acc.name);
    if (!def || !def.type || def.type.kind !== "struct") continue;
    if (def.serialization && def.serialization !== "borsh") continue; // zero-copy: C layout, not walked
    const fields = authorityFields(def.type.fields, types);
    if (!fields.length) continue;
    const disc = acc.discriminator ? Buffer.from(acc.discriminator) : createHash("sha256").update(`account:${acc.name}`).digest().subarray(0, 8);
    out.push({ name: acc.name, discriminator: disc, fields });
  }
  return out.slice(0, MAX_TYPES);
}

// --- classification ------------------------------------------------------------
export function classifyKey(address) {
  if (address === SYSTEM) return { kind: "unset", text: "Unset (the default address): no key holds this role." };
  return isOnCurve(b58decode(address))
    ? { kind: "single-key", text: "One private key holds this role." }
    : { kind: "program-controlled", text: "A program-derived address: a program (multisig, DAO, the protocol itself) must approve." };
}

// rpc(method, params) -> result. identify(address) -> controller info or null (program.mjs).
export async function inspectConfigAuthorities(programId, { rpc, identify = async () => null, idlAccount } = {}) {
  const out = { idl: null, idlAuthority: null, authorities: [], skipped: [], flags: [], note: null };
  let decoded = null;
  if (idlAccount) decoded = idlAccount;
  else {
    try {
      const a = await rpc("getAccountInfo", [anchorIdlAddress(programId), { encoding: "base64" }]);
      if (a && a.value && a.value.owner === programId) decoded = decodeIdlAccount(Buffer.from(a.value.data[0], "base64"));
    } catch {}
  }
  if (!decoded) {
    out.note = "No Anchor IDL on chain: the keys this program stores in its own accounts (admin, fee authority…) could not be listed.";
    return out;
  }
  out.idl = { name: decoded.idl.metadata?.name || decoded.idl.name || null };
  if (decoded.authority && decoded.authority !== SYSTEM) out.idlAuthority = { address: decoded.authority, ...classifyKey(decoded.authority) };

  for (const t of configAccountTypes(decoded.idl)) {
    const end = Math.max(...t.fields.map((f) => f.offset)) + 32;
    let accts;
    try {
      accts = await rpc("getProgramAccounts", [programId, {
        encoding: "base64",
        dataSlice: { offset: 0, length: end },
        filters: [{ memcmp: { offset: 0, bytes: b58encode(t.discriminator) } }],
      }]);
    } catch (e) {
      out.skipped.push({ accountType: t.name, reason: `not enumerable on this RPC (${String(e.message).slice(0, 80)})` });
      continue;
    }
    accts = Array.isArray(accts) ? accts : (accts && accts.value) || [];
    if (accts.length > MAX_ACCOUNTS_PER_TYPE) {
      // Many accounts of one type: per-user state, or config anyone may create (one per pool
      // operator…). Not one protocol-wide role, so no flag; the spread is still worth showing.
      const spread = t.fields.map((f) => {
        const seen = new Map();
        for (const a of accts) {
          const d = Buffer.from(a.account.data[0], "base64");
          if (d.length < f.offset + 32) continue;
          const k = b58encode(d.subarray(f.offset, f.offset + 32));
          seen.set(k, (seen.get(k) || 0) + 1);
        }
        const top = [...seen].sort((x, y) => y[1] - x[1])[0];
        return { field: f.field, distinct: seen.size, mostCommon: top ? { address: top[0], accounts: top[1], ...classifyKey(top[0]) } : null };
      });
      out.skipped.push({ accountType: t.name, accounts: accts.length, reason: `${accts.length} accounts of this type: per-user, or created by anyone; not a single protocol role`, spread });
      continue;
    }
    for (const a of accts) {
      const d = Buffer.from(a.account.data[0], "base64");
      for (const f of t.fields) {
        if (d.length < f.offset + 32) continue;
        const address = b58encode(d.subarray(f.offset, f.offset + 32));
        out.authorities.push({ account: a.pubkey, accountType: t.name, field: f.field, address, ...classifyKey(address) });
      }
    }
  }

  // Name the controller of program-controlled addresses (Squads, DAO), a few at most.
  const pdas = [...new Set(out.authorities.filter((x) => x.kind === "program-controlled").map((x) => x.address))].slice(0, 4);
  for (const addr of pdas) {
    let ctrl = null;
    try { ctrl = await identify(addr); } catch {}
    if (ctrl) for (const x of out.authorities) if (x.address === addr) Object.assign(x, ctrl);
  }

  for (const x of out.authorities) {
    if (x.kind === "single-key")
      out.flags.push({ severity: "medium", id: "config-single-key", text: `${x.accountType}.${x.field} (${x.account}) is a single key, ${x.address}: whoever holds it acts on what that role allows, with no upgrade needed.` });
    if (x.kind === "squads-v4" && x.threshold === 1)
      out.flags.push({ severity: "medium", id: "config-multisig-1-of-n", text: `${x.accountType}.${x.field} is a Squads multisig with threshold 1 of ${x.members}: any single member acts alone.` });
  }
  return out;
}

// Every ed25519 key that can act on the program: upgrade authority and config roles.
// The IDL authority is listed apart: it can only rewrite the interface description (the
// IDL account), never the code, the state or the funds, so it is not counted as acting.
const IDL_ROLE = "IDL authority";
export function keyExposure(upgradeAuthority, config) {
  const keys = new Map();
  const add = (address, role) => {
    if (!address || address === SYSTEM || !isOnCurve(b58decode(address))) return;
    if (!keys.has(address)) keys.set(address, []);
    keys.get(address).push(role);
  };
  if (upgradeAuthority && upgradeAuthority.kind === "single-key") add(upgradeAuthority.address, "upgrade authority");
  for (const x of (config && config.authorities) || []) if (x.kind === "single-key") add(x.address, `${x.accountType}.${x.field}`);
  if (config && config.idlAuthority) add(config.idlAuthority.address, IDL_ROLE);
  const all = [...keys].map(([address, roles]) => ({ address, roles }));
  const list = all.filter((k) => k.roles.some((r) => r !== IDL_ROLE));
  const idlOnly = all.filter((k) => k.roles.every((r) => r === IDL_ROLE)).map((k) => k.address);
  const idlNote = idlOnly.length ? " The IDL authority is a single key too, but it can only edit the published interface description, not the code or the funds." : "";
  return {
    keys: list,
    idlOnly,
    text: list.length
      ? `${list.length} single ed25519 key${list.length > 1 ? "s" : ""} can act on this program. Each is exposed to key theft today and, in the long run, to a quantum computer able to derive a private key from its public key. A multisig with a time lock limits the first; moving roles to a hash-based (Winternitz) vault removes the second.${idlNote}`
      : `No single key can act on this program: every role is held by a program-derived address or is unset.${idlNote}`,
  };
}
