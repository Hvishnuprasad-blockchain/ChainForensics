"""Summarize retained matched journals without writing to the test databases."""

import json
import sqlite3
import sys
from contextlib import closing
from pathlib import Path


def inspect(path):
    with closing(sqlite3.connect(path.resolve().as_uri() + '?mode=ro', uri=True)) as db:
        db.execute('PRAGMA query_only=ON')
        states = dict(db.execute('SELECT state,count(*) FROM v9_anchor_outbox GROUP BY state'))
        hold, = db.execute('SELECT hold FROM v9_anchor_config').fetchone()
        audit = dict(db.execute('SELECT state,count(*) FROM v9_anchor_audit GROUP BY state'))
        decisions, = db.execute('SELECT count(*) FROM v9_decisions').fetchone()
        first, last = db.execute('SELECT min(stamp),max(stamp) FROM v9_anchor_audit').fetchone()
        return {'journal': path.name, 'decisions': decisions, 'hold': hold, 'outbox': states,
                'audit': audit, 'audit_span_seconds': (last - first) / 1_000_000_000}


root, destination = map(Path, sys.argv[1:])
with destination.open('x', encoding='utf-8') as output:
    json.dump([inspect(path) for path in sorted(root.glob('anchoring-*.sqlite'))], output, indent=2)
    output.write('\n')
