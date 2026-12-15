/**
 * Encrypted vault exports and import adapters for Monica Cloud, Bitwarden and KeePass.
 * Import requests are bounded by both item count and encoded JSON size.
 */

import type { MessageKey } from "../i18n";
import type { ItemWrite } from "./client.ts";
import * as mc from "./crypto.ts";
import { emptyPayload, type CustomField, type ItemPayload } from "./items.ts";

const FORMAT = "monica-cloud-export";
const EXPORT_VERSION = 1;
const EXPORT_KDF: mc.Kdf = { ...mc.PBKDF2_DEFAULT, iterations: 600_000 };
const BATCH_ITEMS = 500;
const BATCH_BYTES = 20 * 1024 * 1024;

/** A keyed import error that views can localize. */
export class ImportError extends Error {
  readonly key: MessageKey;

  constructor(key: MessageKey) {
    super(key);
    this.key = key;
  }
}

export interface ImportItem {
  type: number;
  folder: string | null;
  favorite: boolean;
  payload: ItemPayload;
}

export interface ImportPreview {
  source: "monica-cloud" | "bitwarden-json" | "bitwarden-csv" | "keepass-csv";
  needsPassphrase: boolean;
  folders: string[];
  items: ImportItem[];
}

interface PlainExport {
  folders: { id: string; name: string }[];
  items: { type: number; folderId: string | null; favorite: boolean; archived: boolean; payload: ItemPayload }[];
}

interface ExportBundle {
  format: string;
  version: number;
  kdf: mc.KdfJson;
  salt: string;
  iv: string;
  data: string;
}

export async function exportVault(
  items: { type: number; folderId: string | null; favorite: boolean; archived: boolean; payload: ItemPayload }[],
  folders: { id: string; name: string }[],
  passphrase: string
): Promise<string> {
  const plain: PlainExport = {
    folders: folders.map(({ id, name }) => ({ id, name })),
    items: items.map(({ type, folderId, favorite, archived, payload }) => ({ type, folderId, favorite, archived, payload }))
  };
  const salt = mc.randomBytes(16);
  const iv = mc.randomBytes(12);
  const key = await mc.importAesKey(await exportKey(passphrase, salt));
  const ciphertext = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, mc.utf8(JSON.stringify(plain))));
  const bundle: ExportBundle = {
    format: FORMAT,
    version: EXPORT_VERSION,
    kdf: mc.kdfToJson(EXPORT_KDF),
    salt: mc.b64encode(salt),
    iv: mc.b64encode(iv),
    data: mc.b64encode(ciphertext)
  };
  return JSON.stringify(bundle, null, 2);
}

async function exportKey(passphrase: string, salt: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> {
  const material = await crypto.subtle.importKey("raw", mc.utf8(passphrase.normalize("NFC")), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations: EXPORT_KDF.iterations },
    material,
    256
  );
  return new Uint8Array(bits);
}

export function exportFileName(): string {
  return `monica-vault-${new Date().toISOString().slice(0, 10)}.json`;
}

/** Reads and validates an export locally; it never uploads plaintext to the server. */
export async function previewImport(file: File, passphrase: string): Promise<ImportPreview> {
  const text = await file.text();
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    parsed = undefined;
  }
  const root = parsed && typeof parsed === "object" ? (parsed as Record<string, unknown>) : undefined;
  if (root?.format === FORMAT) {
    if (!passphrase) return { source: "monica-cloud", needsPassphrase: true, folders: [], items: [] };
    const plain = await decryptExport(root as unknown as ExportBundle, passphrase);
    return { source: "monica-cloud", needsPassphrase: false, ...readPlainExport(plain) };
  }
  if (root && Array.isArray(root.items)) {
    return fromBitwardenJson(root.items as BitwardenItem[], root.folders as BitwardenFolder[] | undefined);
  }
  return fromCsv(text);
}

/** Minimal API boundary so import batching can be tested without a running server. */
export interface ImportApi {
  importItems(
    folders: { ref: string; name: string }[],
    items: (ItemWrite & { ref?: string; folderRef?: string })[]
  ): Promise<{ folders: { ref: string; folder: { id: string } }[] }>;
}

/** Encrypt each imported item and upload within the server's count/body limits. */
export async function importVault(preview: ImportPreview, userKey: CryptoKey, api: ImportApi): Promise<number> {
  const folderRef = new Map(preview.folders.map((name, index) => [name, `f${index}`]));
  const records: (ItemWrite & { ref: string; folderRef?: string; folderName: string | null })[] = [];
  for (const [index, item] of preview.items.entries()) {
    const encrypted = await mc.encryptItem(userKey, item.payload);
    records.push({
      ref: String(index),
      ...(item.folder && folderRef.has(item.folder) ? { folderRef: folderRef.get(item.folder) } : {}),
      type: item.type,
      folderId: null,
      folderName: item.folder,
      key: encrypted.key,
      data: encrypted.data,
      favorite: item.favorite,
      archived: false
    });
  }
  const folders = await Promise.all(preview.folders.map(async (name, index) => ({
    ref: `f${index}`,
    name: await mc.encryptString(userKey, name)
  })));
  if (records.length === 0 && folders.length === 0) return 0;
  if (folders.length > 2_000) throw new ImportError("import.tooManyFolders");

  const batches: typeof records[] = [];
  let pending: typeof records = [];
  let pendingBytes = 0;
  for (const record of records) {
    const bytes = JSON.stringify(record).length;
    if (pending.length && (pending.length >= BATCH_ITEMS || pendingBytes + bytes > BATCH_BYTES)) {
      batches.push(pending);
      pending = [];
      pendingBytes = 0;
    }
    pending.push(record);
    pendingBytes += bytes;
  }
  if (pending.length) batches.push(pending);
  if (records.length === 0) batches.push([]);

  const folderIds = new Map<string, string>();
  for (let batchIndex = 0; batchIndex < batches.length; batchIndex++) {
    const items = batches[batchIndex].map((record) => {
      const item: ItemWrite & { ref: string; folderRef?: string } = {
        ref: record.ref,
        type: record.type,
        folderId: batchIndex === 0 ? null : (record.folderName ? folderIds.get(record.folderName) ?? null : null),
        favorite: record.favorite,
        key: record.key,
        data: record.data,
        archived: record.archived
      };
      if (batchIndex === 0 && record.folderRef) item.folderRef = record.folderRef;
      return item;
    });
    const response = await api.importItems(batchIndex === 0 ? folders : [], items);
    if (batchIndex === 0) {
      for (const { ref, folder } of response.folders) {
        const index = Number(ref.slice(1));
        if (Number.isInteger(index) && preview.folders[index] !== undefined) {
          folderIds.set(preview.folders[index], folder.id);
        }
      }
    }
  }
  return records.length;
}

function readPlainExport(plain: PlainExport): Pick<ImportPreview, "folders" | "items"> {
  const folderNames = new Map(plain.folders.map(({ id, name }) => [id, name]));
  return {
    folders: plain.folders.map(({ name }) => name),
    items: plain.items.map((item) => ({
      type: item.type,
      folder: (item.folderId && folderNames.get(item.folderId)) || null,
      favorite: item.favorite,
      payload: item.payload
    }))
  };
}

async function decryptExport(bundle: ExportBundle, passphrase: string): Promise<PlainExport> {
  if (bundle.version !== EXPORT_VERSION || !bundle.kdf || !bundle.salt || !bundle.iv || !bundle.data) {
    throw new ImportError("import.unsupported");
  }
  const key = await mc.importAesKey(await exportKey(passphrase, mc.b64decode(bundle.salt)));
  try {
    const bytes = await crypto.subtle.decrypt({ name: "AES-GCM", iv: mc.b64decode(bundle.iv) }, key, mc.b64decode(bundle.data));
    const parsed: unknown = JSON.parse(new TextDecoder().decode(bytes));
    if (!parsed || typeof parsed !== "object" || !Array.isArray((parsed as PlainExport).folders) || !Array.isArray((parsed as PlainExport).items)) {
      throw new Error("invalid export payload");
    }
    return parsed as PlainExport;
  } catch {
    throw new ImportError("import.wrongPassphrase");
  }
}

interface BitwardenFolder {
  id: string;
  name: string;
}

interface BitwardenItem {
  type?: number;
  name?: string;
  notes?: string;
  favorite?: boolean;
  folderId?: string | null;
  login?: { username?: string; password?: string; totp?: string; uris?: { uri?: string }[] };
  card?: { cardholderName?: string; number?: string; expMonth?: string; expYear?: string; code?: string; brand?: string };
  fields?: { name?: string; value?: string; type?: number }[];
  sshKey?: { privateKey?: string; publicKey?: string; fingerprint?: string };
  identity?: Record<string, string | undefined>;
}

const BW_LOGIN = 1;
const BW_NOTE = 2;
const BW_CARD = 3;
const BW_IDENTITY = 4;
const BW_SSH_KEY = 5;

function fromBitwardenJson(items: BitwardenItem[], folders: BitwardenFolder[] | undefined): ImportPreview {
  const folderNames = new Map((folders ?? []).map(({ id, name }) => [id, name]));
  return {
    source: "bitwarden-json",
    needsPassphrase: false,
    folders: (folders ?? []).map(({ name }) => name),
    items: items.flatMap((item) => {
      const converted = bitwardenItem(item, (item.folderId && folderNames.get(item.folderId)) || null);
      return converted ? [converted] : [];
    })
  };
}

function bitwardenItem(entry: BitwardenItem, folder: string | null): ImportItem | undefined {
  const payload: ItemPayload = {
    ...emptyPayload(),
    name: entry.name?.trim() || "Untitled",
    notes: entry.notes ?? "",
    fields: (entry.fields ?? []).map(({ name, value }) => ({ name: name ?? "", value: value ?? "" }))
  };
  let type = 2;
  switch (entry.type) {
    case BW_LOGIN:
      type = 1;
      payload.uris = (entry.login?.uris ?? []).map(({ uri }) => uri ?? "").filter(Boolean);
      payload.login = {
        username: entry.login?.username || undefined,
        password: entry.login?.password || undefined,
        totp: entry.login?.totp || undefined
      };
      if (!payload.login.username && !payload.login.password && !payload.login.totp && !payload.uris.length) return undefined;
      break;
    case BW_CARD:
      type = 3;
      payload.card = {
        holder: entry.card?.cardholderName || undefined,
        number: entry.card?.number || undefined,
        expiry: cardExpiry(entry.card),
        cvv: entry.card?.code || undefined,
        brand: entry.card?.brand || undefined
      };
      break;
    case BW_SSH_KEY:
      type = 8;
      payload.sshKey = {
        privateKey: entry.sshKey?.privateKey || undefined,
        publicKey: entry.sshKey?.publicKey || undefined,
        fingerprint: entry.sshKey?.fingerprint || undefined
      };
      break;
    case BW_IDENTITY:
      for (const [name, value] of Object.entries(entry.identity ?? {})) {
        if (value) (payload.fields ??= []).push({ name, value });
      }
      break;
    case BW_NOTE:
    default:
      break;
  }
  if (!payload.fields?.length) delete payload.fields;
  return { type, folder, favorite: Boolean(entry.favorite), payload };
}

function cardExpiry(card: BitwardenItem["card"]): string | undefined {
  const month = card?.expMonth?.padStart(2, "0");
  const year = card?.expYear;
  return month && year ? `${month}/${year.slice(-2)}` : undefined;
}

const BW_CSV_COLUMNS = [
  "type", "name", "notes", "folder", "favorite", "login_username", "login_password", "login_totp", "login_uri", "login_uris",
  "card_cardholderName", "card_number", "card_expMonth", "card_expYear", "card_code", "card_brand", "fields"
];

function bitwardenCsvType(value: string): number {
  switch (value.trim().toLowerCase()) {
    case "login": return BW_LOGIN;
    case "card": return BW_CARD;
    case "secure note":
    case "securenote": return BW_NOTE;
    case "identity": return BW_IDENTITY;
    case "ssh key":
    case "sshkey": return BW_SSH_KEY;
    default: return Number(value) || BW_LOGIN;
  }
}

function fromCsv(text: string): ImportPreview {
  const rows = parseCsv(text);
  const normalizeColumn = (value: string) => value.trim().replace(/^\uFEFF/, "").replace(/[ _-]/g, "").toLowerCase();
  const header = (rows[0] ?? []).map(normalizeColumn);
  const column = (name: string) => header.indexOf(normalizeColumn(name));
  const keepass = column("Group") >= 0 && column("Title") >= 0 && column("Password") >= 0;
  const bitwarden = column("type") >= 0 && column("name") >= 0;
  if (!keepass && !bitwarden) throw new ImportError("import.unrecognized");
  const known = (keepass ? ["Group", "Title", "Username", "User Name", "Password", "URL", "Notes", "TOTP"] : BW_CSV_COLUMNS)
    .map(normalizeColumn);
  const items = rows.slice(1).flatMap((cells) => {
    const get = (name: string) => cells[column(name)] ?? "";
    if (keepass) {
      const payload: ItemPayload = {
        ...emptyPayload(),
        name: get("Title") || get("Username") || get("User Name") || "Untitled",
        notes: get("Notes"),
        uris: get("URL") ? [get("URL")] : [],
        login: { username: get("Username") || get("User Name") || undefined, password: get("Password") || undefined, totp: get("TOTP") || undefined }
      };
      for (const name of header.filter((value) => !known.includes(value))) {
        const index = header.indexOf(name);
        if (cells[index]) (payload.fields ??= []).push({ name, value: cells[index] });
      }
      if (!payload.fields?.length) delete payload.fields;
      return [{ type: 1, folder: get("Group") || null, favorite: false, payload }];
    }
    const uris = [get("login_uri"), get("login_uris")]
      .filter(Boolean)
      .flatMap((value) => value.split(",").map((uri) => ({ uri: uri.trim() })));
    const identity = Object.fromEntries(header
      .filter((name) => name.startsWith("identity"))
      .map((name) => [name.slice("identity".length), cells[header.indexOf(name)] ?? ""]));
    const entry: BitwardenItem = {
      type: bitwardenCsvType(get("type")),
      name: get("name"),
      notes: get("notes"),
      favorite: get("favorite") === "1",
      login: { username: get("login_username"), password: get("login_password"), totp: get("login_totp"), uris },
      card: get("card_number") ? {
        cardholderName: get("card_cardholderName"),
        number: get("card_number"),
        expMonth: get("card_expMonth"),
        expYear: get("card_expYear"),
        code: get("card_code"),
        brand: get("card_brand")
      } : undefined,
      fields: parseCsvFields(get("fields")),
      identity
    };
    const converted = bitwardenItem(entry, get("folder") || null);
    return converted ? [converted] : [];
  });
  const folders = [...new Set(items.map((item) => item.folder).filter((value): value is string => Boolean(value)))];
  return { source: keepass ? "keepass-csv" : "bitwarden-csv", needsPassphrase: false, folders, items };
}

function parseCsvFields(raw: string): CustomField[] | undefined {
  if (!raw) return undefined;
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) return undefined;
    const fields = parsed.flatMap((field: unknown) => {
      if (!field || typeof field !== "object" || !("name" in field)) return [];
      const name = String(field.name ?? "");
      const value = "value" in field ? String(field.value ?? "") : "";
      return name ? [{ name, value }] : [];
    });
    return fields.length ? fields : undefined;
  } catch {
    return undefined;
  }
}

/** RFC 4180 CSV parser: quotes, escaped quotes, CRLF and embedded newlines. */
export function parseCsv(text: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = "";
  let quoted = false;
  for (let i = 0; i < text.length; i++) {
    const char = text[i];
    if (quoted) {
      if (char === '"' && text[i + 1] === '"') {
        field += '"';
        i++;
      } else if (char === '"') {
        quoted = false;
      } else {
        field += char;
      }
    } else if (char === '"') {
      quoted = true;
    } else if (char === ",") {
      row.push(field);
      field = "";
    } else if (char === "\n") {
      rows.push([...row, field]);
      row = [];
      field = "";
    } else if (char !== "\r") {
      field += char;
    }
  }
  if (quoted) throw new ImportError("import.unrecognized");
  if (field || row.length) rows.push([...row, field]);
  return rows.filter((cells) => cells.some((cell) => cell.trim()));
}
