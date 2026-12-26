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

function main() {
    if (process.argv.length !== 3) throw new Error('Usage: node scripts_v2/prepare_ci.cjs <isolated-workspace>');
    const workspace = fs.realpathSync(process.argv[2]);
    if (workspace === fs.realpathSync(repo) || fs.existsSync(path.join(workspace, '.git'))) {
        throw new Error('The destination must be an isolated workspace without Git metadata');
    }
    if (git('rev-parse', 'refs/tags/v1-frozen').toString().trim() !== frozen) {
        throw new Error('Unexpected v1-frozen tag');
    }
    const tracked = git('ls-tree', '-r', '--name-only', '-z', frozen).toString().split('\0').filter(Boolean);
    git('diff', '--exit-code', frozen, '--', ...tracked);
    const expectedPaths = [...tracked, ...fixturePaths].sort();
    const manifest = fs.readFileSync(path.join(repo, 'baseline/manifest.sha256'), 'utf8');
    const rows = manifest.trimEnd().split(/\r?\n/);
    if (rows.length !== 107 || expectedPaths.length !== rows.length) throw new Error('Incomplete protected manifest');

    for (const [index, row] of rows.entries()) {
        const record = row.match(/^([0-9a-f]{64})  (.+)$/);
        const name = expectedPaths[index];
        if (!record || record[2] !== name) throw new Error(`Unexpected manifest entry for ${name}`);
        const bytes = fixturePaths.includes(name)
            ? fs.readFileSync(path.join(repo, 'baseline', 'ci-editor', path.basename(name)))
            : git('show', `${frozen}:${name}`);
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
        const restored = restoreBytes(name, bytes, record[1]);
        if (fs.existsSync(destination)) fs.unlinkSync(destination);
        fs.writeFileSync(destination, restored, { flag: 'wx' });
    }
    console.log(`Prepared ${rows.length} checksum-verified protected files`);
}

main();
