const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const [receipt, candidate] = process.argv.slice(2);
const read = (file) => fs.readFileSync(path.join(receipt, file), 'utf8');
assert.equal(read('lanes/commit.txt').trim(), candidate);
assert.deepEqual(read('lanes/exit-codes.txt').trim().split(/\r?\n/), ['original=0', 'corrected=0']);

const lanes = ['original', 'corrected'].map((lane) => {
    const coverage = (version) => JSON.parse(read(`lanes/${lane}/python-${version}-coverage.json`));
    const v1 = coverage('v1');
    const v2 = coverage('v2');
    assert(v2.files['cf_v2/gateway/app.py']);
    assert(!Object.keys(v2.files).some((file) => file.startsWith('cf_v2/tx_firewall/')));
    assert(v1.totals.percent_covered >= 80);
    assert(v2.totals.percent_covered >= 85);
    const manifest = Object.fromEntries(['before', 'after'].map((phase) => {
        const receipt = read(`lanes/${lane}/manifest-${phase}.log`);
        assert.match(receipt, /^Exit code = 0\r?$/m);
        const verified = Number(receipt.match(/^Verified (\d+) protected files\r?$/m)?.[1]);
        assert.equal(verified, 107);
        return [phase, verified];
    }));
    const tests = read(`lanes/${lane}/pytest-v2.log`).match(/\d+ passed, \d+ skipped/g).at(-1);
    return { lane, suiteExit: 0, tests, v1Coverage: v1.totals.percent_covered,
        v2Coverage: v2.totals.percent_covered, manifest };
});

const result = { candidate, wrapperExit: Number(read('exit.txt')), lanes };
fs.writeFileSync(path.join(receipt, 'validated-results.json'), JSON.stringify(result, null, 2) + '\n', { flag: 'wx' });
console.log(JSON.stringify(result, null, 2));
