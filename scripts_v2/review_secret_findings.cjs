const { execFileSync } = require('node:child_process');
const { createHash } = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const policy = require('../baseline/gitleaks-frozen-review.json');

function fileMatches(mode, target, name, expected) {
    try {
        let contents;
        if (mode === 'git') {
            contents = execFileSync('git', ['-C', target, 'show', `${policy.commit}:${name}`]);
        } else {
            const candidate = fs.realpathSync(path.join(target, name));
            if (candidate !== path.join(target, name)) return false;
            contents = fs.readFileSync(candidate);
        }
        return createHash('sha256').update(contents).digest('hex') === expected;
    } catch {
        return false;
    }
}

function review(mode, target, findings) {
    if (mode !== 'git' && mode !== 'dir') throw new Error('Invalid scan mode');
    const root = fs.realpathSync(target);
    const checkedFiles = new Map();
    const seen = new Set();
    const entries = [];

    for (const { RuleID, File, StartLine, EndLine, Commit, Fingerprint } of findings) {
        const name = mode === 'git' ? File : path.relative(root, path.resolve(root, File)).split(path.sep).join('/');
        const entry = Object.hasOwn(policy.files, name) ? policy.files[name] : undefined;
        const identity = `${name}:${RuleID}:${StartLine}:${EndLine}`;
        let disposition = 'unresolved';
        if (entry && entry.rule === RuleID && (mode === 'git' ? Commit === policy.commit : !Commit) &&
            entry.spans.some(([start, end]) => start === StartLine && end === EndLine) && !seen.has(identity)) {
            if (!checkedFiles.has(name)) {
                checkedFiles.set(name, fileMatches(mode, root, name, entry.sha256));
            }
            if (checkedFiles.get(name)) disposition = entry.classification;
        }
        seen.add(identity);
        entries.push({ RuleID, File, StartLine, EndLine, Commit, Fingerprint, disposition });
    }
    return entries;
}

if (require.main === module) {
    const [mode, target, source, destination, scannerStatus] = process.argv.slice(2);
    const contents = fs.readFileSync(source, 'utf8');
    const findings = contents ? JSON.parse(contents) : [];
    if (!Array.isArray(findings)) throw new Error('Unexpected Gitleaks report format');
    const entries = review(mode, target, findings);
    fs.writeFileSync(destination, JSON.stringify(entries, null, 2) + '\n');
    if ((scannerStatus === '23' && !entries.length) || (scannerStatus === '0' && entries.length)) {
        throw new Error('Inconsistent Gitleaks exit code and report');
    }
    const unresolved = entries.filter(entry => entry.disposition === 'unresolved').length;
    console.log(`Gitleaks ${mode}: raw exit ${scannerStatus}, reviewed ${entries.length - unresolved}, unresolved ${unresolved}`);
    process.exitCode = ['0', '23'].includes(scannerStatus) ? (unresolved ? 23 : 0) : Number(scannerStatus);
}

module.exports = { review };
