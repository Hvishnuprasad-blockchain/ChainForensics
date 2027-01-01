"""Transaction-scoped accounting for the approved rolling source window."""

from dataclasses import dataclass

from cf_v2.canonical import canonical_bytes

WINDOW_NS = 60_000_000_000

SCHEMA = (
    'CREATE TABLE IF NOT EXISTS v9_rate_clock (singleton INTEGER PRIMARY KEY CHECK(singleton = 1), stamp INTEGER NOT NULL)',
    'CREATE TABLE IF NOT EXISTS v9_rate_attempts (sequence INTEGER PRIMARY KEY, source BLOB NOT NULL, stamp INTEGER NOT NULL)',
    'CREATE INDEX IF NOT EXISTS v9_rate_by_source ON v9_rate_attempts(source, stamp)',
    'CREATE INDEX IF NOT EXISTS v9_rate_by_age ON v9_rate_attempts(stamp)',
)


@dataclass(frozen=True, slots=True)
class Source:
    deployment: str
    chain_id: int
    genesis: str
    principal: str
    sender: str

    def key(self):
        return canonical_bytes([self.deployment, self.chain_id, self.genesis, self.principal, self.sender])


def reserve(db, source, stamp):
    """Count in database admission order. Caller owns the write transaction."""
    last = db.execute('SELECT stamp FROM v9_rate_clock WHERE singleton = 1').fetchone()
    if last is not None and stamp < last[0]:
        return None
    key = source.key()
    db.execute('INSERT OR REPLACE INTO v9_rate_clock VALUES (1, ?)', (stamp,))
    db.execute('INSERT INTO v9_rate_attempts(source, stamp) VALUES (?, ?)', (key, stamp))
    cutoff = stamp - WINDOW_NS
    # Bounded cleanup. The count predicate excludes expired entries even when cleanup falls behind.
    db.execute('DELETE FROM v9_rate_attempts WHERE sequence IN ('
               'SELECT sequence FROM v9_rate_attempts WHERE stamp <= ? ORDER BY stamp LIMIT 256)', (cutoff,))
    return db.execute('SELECT COUNT(*) FROM v9_rate_attempts WHERE source = ? AND stamp > ?', (key, cutoff)).fetchone()[0]
