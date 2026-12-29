const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { createHash } = require("node:crypto");
const spec = require("./provenance.json");
const workspace = fs.realpathSync(process.argv[2] || path.dirname(__dirname));
const valueHash = value => createHash("sha256").update(value).digest("hex");
assert.equal(valueHash(fs.readFileSync(path.join(workspace, "package-lock.json"))), spec.lockSha256, "Lock digest mismatch");
const target = path.join(workspace, spec.helper);
assert.equal(fs.realpathSync(target), target, "Helper path resolves outside the expected installed file");
const source = fs.readFileSync(target, "utf8");
if (valueHash(source) === spec.afterSha256) {
  console.log("Exact patched helper already present.");
  process.exit(0);
}
assert.notEqual(process.argv[3], "--check", "Expected the exact patched helper");
const sourceHash = valueHash(source);
const firstEdit = sourceHash === spec.firstPatchSha256 ? 1 : 0;
assert.equal(sourceHash, firstEdit ? spec.firstPatchSha256 : spec.beforeSha256, "Upstream helper digest mismatch");
let updated = source;
for (const edit of spec.edits.slice(firstEdit)) {
  assert.equal(updated.split(edit.from).length, 2, "Unexpected replacement count");
  updated = updated.replace(edit.from, edit.to);
}
assert.equal(valueHash(updated), spec.afterSha256, "Patched helper digest mismatch");
const temporary = target + ".zod4-compat." + process.pid;
fs.writeFileSync(temporary, updated, { flag: "wx", mode: fs.statSync(target).mode & 0o777 });
fs.renameSync(temporary, target);
assert.equal(valueHash(fs.readFileSync(target)), spec.afterSha256);
console.log("Applied verified validation compatibility changes.");
