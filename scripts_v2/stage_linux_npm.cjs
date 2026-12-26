const fs = require('node:fs');
const manifest = require('../package.json');
const lock = require('../package-lock.json');

const windows = '@nomicfoundation/edr-win32-x64-msvc';
const linux = '@nomicfoundation/edr-linux-x64-gnu';
const edr = lock.packages['node_modules/@nomicfoundation/edr'];
if (process.platform !== 'linux' || process.arch !== 'x64' ||
    manifest.dependencies[windows] !== edr.optionalDependencies[windows] ||
    lock.packages[`node_modules/${linux}`].version !== edr.optionalDependencies[linux]) {
    throw new Error('Unexpected platform or frozen EDR dependency tree');
}
delete manifest.dependencies[windows];
delete lock.packages[''].dependencies[windows];
lock.packages[`node_modules/${windows}`].optional = true;
lock.dependencies[windows].optional = true;
fs.mkdirSync('.npm-linux');
fs.writeFileSync('.npm-linux/package.json', JSON.stringify(manifest, null, 2) + '\n', { flag: 'wx' });
fs.writeFileSync('.npm-linux/package-lock.json', JSON.stringify(lock, null, 2) + '\n', { flag: 'wx' });
