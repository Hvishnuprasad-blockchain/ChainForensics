// Scoped to tagged traffic from the disposable Slice 5 diagnostic fixture.
const fs = require('node:fs');
const { Server } = require('node:http');
const { hrtime } = require('node:process');

const destination = process.env.CF_V9_NODE_TRACE;
if (destination) {
    const fd = fs.openSync(destination, 'a', 0o600);
    const emit = Server.prototype.emit;
    const scheduler = () => fs.readFileSync('/proc/thread-self/schedstat', 'utf8').trim().split(/\s+/).map(Number);
    Server.prototype.emit = function (event, request, response) {
        const tag = event === 'request' && request.headers['x-cf-v9-profile'];
        if (typeof tag !== 'string' || !/^[pw][0-9]{1,3}$/.test(tag)) {
            return emit.apply(this, arguments);
        }
        const hookStart = hrtime.bigint();
        const started = scheduler();
        const start = hrtime.bigint();
        const send = response.end;
        response.end = function () {
            const end = hrtime.bigint();
            const endStats = scheduler();
            const record = {
                tag, pid: process.pid, start: Number(start) / 1e9, end: Number(end) / 1e9,
                cpu_ms: (endStats[0] - started[0]) / 1e6,
                runqueue_ms: (endStats[1] - started[1]) / 1e6,
                entry_hook_ms: Number(start - hookStart) / 1e6,
                exit_sample_ms: Number(hrtime.bigint() - end) / 1e6,
            };
            fs.writeSync(fd, JSON.stringify(record) + '\n');
            return send.apply(this, arguments);
        };
        return emit.apply(this, arguments);
    };
}
