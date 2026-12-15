import assert from "node:assert/strict";
import { emptyPayload } from "../src/lib/items.ts";
import * as mc from "../src/lib/crypto.ts";
import { exportVault, ImportError, importVault, parseCsv, previewImport } from "../src/lib/transfer.ts";

function file(text: string, name = "vault.json") {
  return { name, async text() { return text; } } as unknown as File;
}

const userKey = await mc.importAesKey(mc.randomBytes(32));
const payload = emptyPayload();
payload.name = "Work email";
payload.login = { username: "alice", password: "correct horse", totp: undefined };
payload.uris = ["https://mail.example.com"];

const exportText = await exportVault(
  [{ type: 1, folderId: "folder-1", favorite: true, archived: false, payload }],
  [{ id: "folder-1", name: "Personal" }],
  "file-only export password"
);
const imported = await previewImport(file(exportText), "file-only export password");
assert.equal(imported.source, "monica-cloud");
assert.deepEqual(imported.folders, ["Personal"]);
assert.equal(imported.items[0].folder, "Personal");
assert.equal(imported.items[0].payload.login?.password, "correct horse");
await assert.rejects(previewImport(file(exportText), "wrong password"), (error: unknown) => error instanceof ImportError && error.key === "import.wrongPassphrase");
assert.equal((await previewImport(file(exportText), "")).needsPassphrase, true);

const bitwardenJson = await previewImport(
  file(JSON.stringify({
    folders: [{ id: "bw-folder", name: "Work" }],
    items: [{ type: 1, name: "Mail", folderId: "bw-folder", login: { username: "bob", password: "secret", uris: [{ uri: "https://mail.example" }] } }]
  })),
  ""
);
assert.equal(bitwardenJson.source, "bitwarden-json");
assert.equal(bitwardenJson.items[0].folder, "Work");
assert.equal(bitwardenJson.items[0].payload.login?.password, "secret");

const bitwardenCsv = await previewImport(
  file([
    "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp",
    '"Work",1,login,"Mail, work","","[]",0,https://mail.example,bob,s3cret,""'
  ].join("\r\n"), "bitwarden.csv"),
  ""
);
assert.equal(bitwardenCsv.source, "bitwarden-csv");
assert.equal(bitwardenCsv.items[0].payload.name, "Mail, work");
assert.equal(bitwardenCsv.items[0].payload.login?.password, "s3cret");
assert.equal(bitwardenCsv.items[0].folder, "Work");

const keepassCsv = await previewImport(
  file('Group,Title,User Name,Password,URL,Notes\r\nPersonal,"Site, one",alice,secret,https://example.com,"two lines\r\ninside"', "keepass.csv"),
  ""
);
assert.equal(keepassCsv.source, "keepass-csv");
assert.equal(keepassCsv.items[0].payload.name, "Site, one");
assert.equal(keepassCsv.items[0].payload.login?.username, "alice");
assert.equal(keepassCsv.items[0].payload.notes, "two lines\r\ninside");
assert.deepEqual(parseCsv('"a,b","line 1\nline 2","a""b"'), [["a,b", "line 1\nline 2", 'a"b']]);

// A folderRef is valid only within one server import request. The next batch must use the
// concrete folder id returned by the first request.
const batchPreview = {
  source: "bitwarden-json" as const,
  needsPassphrase: false,
  folders: ["Work"],
  items: Array.from({ length: 501 }, (_, index) => {
    const item = emptyPayload();
    item.name = `item-${index}`;
    return { type: 1, folder: "Work", favorite: false, payload: item };
  })
};
const calls: { folders: { ref: string; name: string }[]; items: (Record<string, unknown>)[] }[] = [];
const count = await importVault(batchPreview, userKey, {
  async importItems(folders, items) {
    calls.push({ folders, items });
    return {
      folders: folders.map(({ ref }) => ({ ref, folder: { id: `database-${ref}` } }))
    };
  }
});
assert.equal(count, 501);
assert.equal(calls.length, 2);
assert.equal(calls[0].items.length, 500);
assert.equal(calls[0].items[0].folderRef, "f0");
assert.equal(calls[1].items.length, 1);
assert.equal(calls[1].items[0].folderId, "database-f0");
assert.equal(calls[1].items[0].folderRef, undefined);

console.log("vault import/export: encrypted round-trip, wrong passphrase, Bitwarden JSON/CSV, KeePass CSV, RFC 4180 and cross-batch folder mapping passed");
