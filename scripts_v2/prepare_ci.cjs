const { execFileSync } = require('node:child_process');
const { createHash } = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const repo = path.resolve(__dirname, '..');
const frozen = '2e98ef9269c0ff17b063709c7c46073649060eb7';
const fixturePaths = ['.vscode/launch.json', '.vscode/tasks.json'];
const mixedLineEndings = new Map([
    ['logs/training_runs.jsonl', new Set([2, 3])],
    ['tests/test_sprint6_business_logic.py', new Set([468])],
]);

function git(...args) {
    return execFileSync('git', args, { cwd: repo, maxBuffer: 32 * 1024 * 1024 });
}

function checksum(bytes) {
    return createHash('sha256').update(bytes).digest('hex');
}

function restoreBytes(name, blob, expected) {
    if (checksum(blob) === expected) return blob;

    const mixedLines = mixedLineEndings.get(name);
    const lines = blob.toString('utf8').split('\n');
    const rebuilt = Buffer.from(lines.map((line, index) => {
        const endsInNewline = index < lines.length - 1;
        const needsCR = !mixedLines || mixedLines.has(index + 1);
        return endsInNewline && needsCR ? `${line}\r` : line;
    }).join('\n'));
    if (checksum(rebuilt) !== expected) throw new Error(`Cannot restore protected bytes for ${name}`);
    return rebuilt;
}

function readManifest(file, expectedPaths) {
    const rows = fs.readFileSync(path.join(repo, 'baseline', file), 'utf8').trimEnd().split(/\r?\n/);
    if (rows.length !== 107 || expectedPaths.length !== rows.length) throw new Error('Incomplete protected manifest');
    return new Map(rows.map((row, index) => {
        const record = row.match(/^([0-9a-f]{64})  (.+)$/);
        const name = expectedPaths[index];
        if (!record || record[2] !== name) throw new Error(`Unexpected manifest entry for ${name}`);
        return [name, record[1]];
    }));
}

function main() {
    const baseline = process.argv[3] ?? 'original';
    if (process.argv.length < 3 || process.argv.length > 4 || !['original', 'corrected'].includes(baseline)) {
        throw new Error('Usage: node scripts_v2/prepare_ci.cjs <isolated-workspace> [original|corrected]');
    }
    const workspace = fs.realpathSync(process.argv[2]);
    if (workspace === fs.realpathSync(repo) || fs.existsSync(path.join(workspace, '.git'))) {
        throw new Error('The destination must be an isolated workspace without Git metadata');
    }
    if (git('rev-parse', 'refs/tags/v1-frozen').toString().trim() !== frozen) {
        throw new Error('Unexpected v1-frozen tag');
    }
    const tracked = git('ls-tree', '-r', '--name-only', '-z', frozen).toString().split('\0').filter(Boolean);
    const expectedPaths = [...tracked, ...fixturePaths].sort();
    const original = readManifest('manifest.sha256', expectedPaths);
    const revised = readManifest('v1-revised.sha256', expectedPaths);
    const authorized = expectedPaths.filter(name => original.get(name) !== revised.get(name));
    const changed = git('diff', '--name-only', '--no-renames', '-z', frozen, '--', ...tracked)
        .toString().split('\0').filter(Boolean).sort();
    if (authorized.some(name => fixturePaths.includes(name)) ||
        JSON.stringify(changed) !== JSON.stringify(authorized)) {
        throw new Error('Frozen checkout changes do not match the authorized revision manifest');
    }

    for (const name of expectedPaths) {
        const bytes = fixturePaths.includes(name)
            ? fs.readFileSync(path.join(repo, 'baseline', 'ci-editor', path.basename(name)))
            : git('show', `${frozen}:${name}`);
        const originalBytes = restoreBytes(name, bytes, original.get(name));
        let restored = originalBytes;
        if (original.get(name) !== revised.get(name)) {
            const revisedFile = path.join(repo, name);
            if (!fs.lstatSync(revisedFile).isFile()) throw new Error(`Invalid revised file: ${name}`);
            const checkoutBytes = fs.readFileSync(revisedFile);
            const lfBytes = Buffer.from(checkoutBytes.toString('utf8').replace(/\r\n/g, '\n'));
            const revisedBytes = checksum(lfBytes) === revised.get(name)
                ? lfBytes
                : restoreBytes(name, checkoutBytes, revised.get(name));
            if (baseline === 'corrected') restored = revisedBytes;
        }
        const destination = path.join(workspace, name);
        const directory = path.dirname(destination);
        fs.mkdirSync(directory, { recursive: true });
        const parent = fs.realpathSync(directory);
        if (parent !== workspace && !parent.startsWith(`${workspace}${path.sep}`)) {
            throw new Error(`Destination escaped the isolated workspace: ${name}`);
        }
        if (fs.existsSync(destination) && fs.lstatSync(destination).isSymbolicLink()) {
            throw new Error(`Refusing symlink destination: ${name}`);
        }
        if (fs.existsSync(destination)) fs.unlinkSync(destination);
        fs.writeFileSync(destination, restored, { flag: 'wx' });
    }
    console.log(`Prepared ${expectedPaths.length} checksum-verified protected files for the ${baseline} baseline`);
}

main();
