/**
 * Vault export and import. Exports are encrypted with a passphrase chosen for the
 * file (never the master password), so an export can be stored anywhere. Imports accept
 * Monica Cloud exports and plain-text Bitwarden (JSON and CSV) and KeePass CSV files.
 */

import type { MessageKey } from "../i18n";
import type { ItemWrite } from "./client";
import * as mc from "./crypto";
import { emptyPayload, type CustomField, type ItemPayload } from "./items";
import { client } from "./session";

const FORMAT = "monica-cloud-export";
const EXPORT_VERSION = 1;
const EXPORT_KDF: mc.Kdf = { ...mc.PBKDF2_DEFAULT, iterations: 600_000 };
/** The server accepts up to 2 000 folders and 10 000 items per request; batches stay well below. */
const BATCH = 500;

/** A message key, so the view can show the error in the user's language. */
export class ImportError extends Error {
  constructor(readonly key: MessageKey) {
    super(key);
  }
}

/** One item of an import: decrypted content plus where it goes. */
export interface ImportItem {
  type: number;
  folder: string | null;
  favorite: boolean;
  payload: ItemPayload;
}

/** What a file contains, shown for confirmation before anything is uploaded. */
export interface ImportPreview {
  source: "monica-cloud" | "bitwarden-json" | "bitwarden-csv" | "keepass-csv";
  /** Password-protected files ask for the passphrase before they can be read. */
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
  /** AES-256-GCM ciphertext of the `PlainExport` JSON. */
  data: string;
}

// ---------------------------------------------------------------------------
// Export

export async function exportVault(items: { type: number; folderId: string | null; favorite: boolean; archived: boolean; payload: ItemPayload }[], folders: { id: string; name: string }[], passphrase: string): Promise<string> {
  const plain: PlainExport = {
    folders: folders.map((folder) => ({ id: folder.id, name: folder.name })),
    items: items.map((item) => ({
      type: item.type,
      folderId: item.folderId,
      favorite: item.favorite,
      archived: item.archived,
      payload: item.payload
    }))
  };
  const salt = mc.randomBytes(16);
  const iv = mc.randomBytes(12);
  const key = await mc.importAesKey(await exportKey(passphrase, salt));
  const data = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, mc.utf8(JSON.stringify(plain))));
  const bundle: ExportBundle = {
    format: FORMAT,
    version: EXPORT_VERSION,
    kdf: mc.kdfToJson(EXPORT_KDF),
    salt: mc.b64encode(salt),
    iv: mc.b64encode(iv),
    data: mc.b64encode(data)
  };
  return JSON.stringify(bundle, null, 2);
}

async function exportKey(passphrase: string, salt: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> {
  const material = await crypto.subtle.importKey("raw", mc.utf8(passphrase.normalize("NFC")), "PBKDF2", false, ["deriveBits"]);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations: EXPORT_KDF.iterations }, material, 256));
}

export function exportFileName(): string {
  return `monica-vault-${new Date().toISOString().slice(0, 10)}.json`;
}

// ---------------------------------------------------------------------------
// Import

/** Reads a file far enough to show what it contains; nothing reaches the server yet. */
export async function previewImport(file: File, passphrase: string): Promise<ImportPreview> {
  const text = await file.text();
  let json: unknown;
  try {
    json = JSON.parse(text);
  } catch {
    json = undefined;
  }
  const object = typeof json === "object" && json !== null ? (json as Record<string, unknown>) : undefined;
  if (object?.format === FORMAT) {
    if (!passphrase) return { source: "monica-cloud", needsPassphrase: true, folders: [], items: [] };
    const bundle = object as unknown as ExportBundle;
    return { source: "monica-cloud", needsPassphrase: false, ...readPlainExport(await decryptExport(bundle, passphrase)) };
  }
  if (object && Array.isArray(object.items)) {
    return fromBitwardenJson(object.items as BitwardenItem[], object.folders as BitwardenFolder[] | undefined);
  }
  return fromCsv(text);
}

/** Encrypts the preview's items and uploads them in batches; returns the number of items. */
export async function importVault(preview: ImportPreview, userKey: CryptoKey): Promise<number> {
  const folderRef = new Map(preview.folders.map((name, index) => [name, `f${index}`]));
  const records: (ItemWrite & { ref: string; folderRef?: string })[] = [];
  for (const [index, item] of preview.items.entries()) {
    const encrypted = await mc.encryptItem(userKey, item.payload);
    records.push({
      ref: String(index),
      ...(item.folder && folderRef.has(item.folder) ? { folderRef: folderRef.get(item.folder) } : {}),
      type: item.type,
      folderId: null,
      key: encrypted.key,
      data: encrypted.data,
      favorite: item.favorite,
      archived: false
    });
  }
  const folders = [
    ...(await Promise.all(preview.folders.map(async (name, index) => ({ ref: `f${index}`, name: await mc.encryptString(userKey, name) }))))
  ];
  for (let start = 0; start < records.length; start += BATCH) {
    await client.importItems(start === 0 ? folders : [], records.slice(start, start + BATCH));
  }
  return records.length;
}

function readPlainExport(plain: PlainExport): Pick<ImportPreview, "folders" | "items"> {
  const folderNames = new Map(plain.folders.map((folder) => [folder.id, folder.name]));
  return {
    folders: plain.folders.map((folder) => folder.name),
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
  const salt = mc.b64decode(bundle.salt);
  const key = await mc.importAesKey(await exportKey(passphrase, salt));
  try {
    const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: mc.b64decode(bundle.iv) }, key, mc.b64decode(bundle.data));
    const parsed = JSON.parse(new TextDecoder().decode(plain)) as PlainExport;
    if (!Array.isArray(parsed.items)) throw new Error("no items");
    return parsed;
  } catch {
    throw new ImportError("import.wrongPassphrase");
  }
}

// ---------------------------------------------------------------------------
// Bitwarden JSON and CSV

interface BitwardenFolder {
  id: string;
  name: string;
}

/** The fields of a Bitwarden export that this importer reads. */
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

/** Bitwarden's numeric cipher types; `identity` and unknown types become secure notes here. */
const BITWARDEN_LOGIN = 1;
const BITWARDEN_NOTE = 2;
const BITWARDEN_CARD = 3;
const BITWARDEN_SSH_KEY = 5;

function fromBitwardenJson(items: BitwardenItem[], folders: BitwardenFolder[] | undefined): ImportPreview {
  const folderNames = new Map((folders ?? []).map((folder) => [folder.id, folder.name]));
  return {
    source: "bitwarden-json",
    needsPassphrase: false,
    folders: (folders ?? []).map((folder) => folder.name),
    items: items.flatMap((item) => bitwardenItem(item, (item.folderId && folderNames.get(item.folderId)) || null) ?? [])
  };
}

/** Maps one Bitwarden item, or returns nothing when it has no content worth importing. */
function bitwardenItem(entry: BitwardenItem, folder: string | null): ImportItem | undefined {
  const payload: ItemPayload = {
    ...emptyPayload(),
    name: entry.name?.trim() || "Untitled",
    notes: entry.notes ?? "",
    fields: (entry.fields ?? []).map((field) => ({ name: field.name ?? "", value: field.value ?? "" }))
  };
  let type = 2;
  switch (entry.type) {
    case BITWARDEN_LOGIN:
      type = 1;
      payload.uris = (entry.login?.uris ?? []).map((uri) => uri.uri ?? "").filter(Boolean);
      payload.login = {
        username: entry.login?.username || undefined,
        password: entry.login?.password || undefined,
        totp: entry.login?.totp || undefined
      };
      if (!payload.login.username && !payload.login.password && !payload.login.totp && !payload.uris.length) return undefined;
      break;
    case BITWARDEN_CARD:
      type = 3;
      payload.card = {
        holder: entry.card?.cardholderName || undefined,
        number: entry.card?.number || undefined,
        expiry: expiry(entry.card),
        cvv: entry.card?.code || undefined,
        brand: entry.card?.brand || undefined
      };
      break;
    case BITWARDEN_SSH_KEY:
      type = 8;
      payload.sshKey = {
        privateKey: entry.sshKey?.privateKey || undefined,
        publicKey: entry.sshKey?.publicKey || undefined,
        fingerprint: entry.sshKey?.fingerprint || undefined
      };
      break;
    default:
      // Identities and unknown types become secure notes with one custom field per attribute.
      for (const [label, value] of Object.entries(entry.identity ?? {})) {
        if (value) payload.fields!.push({ name: label, value });
      }
  }
  if (!payload.fields?.length) delete payload.fields;
  return { type, folder, favorite: Boolean(entry.favorite), payload };
}

function expiry(card: BitwardenItem["card"]): string | undefined {
  const month = card?.expMonth?.padStart(2, "0");
  const year = card?.expYear;
  return month && year ? `${month}/${year.slice(-2)}` : undefined;
}

// ---------------------------------------------------------------------------
// CSV (Bitwarden and KeePass)

/** RFC 4180: quoted fields may contain commas, doubled quotes and line breaks. */
export function parseCsv(text: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = "";
  let quoted = false;
  const endRow = () => {
    rows.push([...row, field]);
    row = [];
    field = "";
  };
  for (let i = 0; i < text.length; i++) {
    const char = text[i];
    if (quoted) {
      if (char === '"' && text[i + 1] === '"') {
        field += '"';
        i++;
      } else if (char === '"') quoted = false;
      else field += char;
    } else if (char === '"') {
      quoted = true;
    } else if (char === ",") {
      row.push(field);
      field = "";
    } else if (char === "\n") {
      endRow();
    } else if (char !== "\r") {
      field += char;
    }
  }
  if (quoted) throw new ImportError("import.unrecognized");
  if (field || row.length) endRow();
  return rows.filter((cells) => cells.some((cell) => cell.trim()));
}

function fromCsv(text: string): ImportPreview {
  const rows = parseCsv(text);
  const header = (rows[0] ?? []).map((cell) => cell.trim().replace(/^\uFEFF/, "").toLowerCase());
  const column = (name: string) => header.indexOf(name.toLowerCase());
  const keepass = column("Group") >= 0 && column("Title") >= 0 && column("Password") >= 0;
  const bitwarden = column("type") >= 0 && column("name") >= 0;
  if (!keepass && !bitwarden) throw new ImportError("import.unrecognized");

  const known = keepass ? ["Group", "Title", "Username", "Password", "URL", "Notes", "TOTP"] : BITWARDEN_CSV_COLUMNS;
  const items = rows.slice(1).flatMap((cells) => {
    const get = (name: string) => cells[column(name)] ?? "";
    if (keepass) {
      const payload: ItemPayload = {
        ...emptyPayload(),
        name: get("Title") || get("Username") || "Untitled",
        notes: get("Notes"),
        uris: get("URL") ? [get("URL")] : [],
        login: { username: get("Username") || undefined, password: get("Password") || undefined, totp: get("TOTP") || undefined }
      };
      for (const name of header.filter((h) => !known.includes(h))) {
        if (get(name)) (payload.fields ??= []).push({ name, value: get(name) });
      }
      if (!payload.fields?.length) delete payload.fields;
      return [{ type: 1, folder: get("Group") || null, favorite: false, payload }];
    }
    const entry: BitwardenItem = {
      type: Number(get("type")) || 1,
      name: get("name"),
      notes: get("notes"),
      favorite: get("favorite") === "1",
      login: { username: get("login_username"), password: get("login_password"), totp: get("login_totp"), uris: get("login_uris") ? [{ uri: get("login_uris") }] : [] },
      card: get("card_number") ? { cardholderName: get("card_cardholderName"), number: get("card_number"), expMonth: get("card_expMonth"), expYear: get("card_expYear"), code: get("card_code"), brand: get("card_brand") } : undefined,
      fields: parseCsvFields(get("fields"))
    };
    return bitwardenItem(entry, get("folder") || null) ?? [];
  });
  return {
    source: keepass ? "keepass-csv" : "bitwarden-csv",
    needsPassphrase: false,
    folders: [...new Set(items.map((item) => item.folder).filter((folder): folder is string => Boolean(folder)))],
    items
  };
}

/** Column names of a Bitwarden CSV export; every other column becomes a custom field. */
const BITWARDEN_CSV_COLUMNS = [
  "type", "name", "notes", "folder", "favorite", "login_username", "login_password", "login_totp", "login_uris",
  "card_cardholderName", "card_number", "card_expMonth", "card_expYear", "card_code", "card_brand", "fields"
];

/** Bitwarden's CSV `fields` column holds a JSON array of `{ name, value }` objects. */
function parseCsvFields(raw: string): CustomField[] | undefined {
  if (!raw) return undefined;
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) return undefined;
    const fields = parsed.flatMap((field: unknown) => {
      if (typeof field !== "object" || field === null || !("name" in field)) return [];
      const name = String(field.name ?? "");
      const value = "value" in field ? String(field.value ?? "") : "";
      return name ? [{ name, value }] : [];
    });
    return fields.length ? fields : undefined;
  } catch {
    return undefined;
  }
}
