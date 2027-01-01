"""Evaluate retained matched samples and distinguish partial measurements from gates."""

import json
import sys
from math import ceil
from pathlib import Path
from statistics import median

LIMITS = {
    'monitor': ('direct', dict(median=10, p95=25, p99=50, maximum=150)),
    'simulation': ('monitor', dict(median=15, p95=50, p99=125, maximum=300)),
    'anchoring': ('monitor', dict(p95=15, p99=40)),
    'enforce': ('direct', dict(median=15, p95=50, p99=100, maximum=300)),
}


def report_lane(root, concurrency):
    samples = {}
    for mode in ('direct', *LIMITS):
        samples[mode] = {}
        for repetition in range(1, 6):
            path = root / f'matched-c{concurrency}-r{repetition}-{mode}.json'
            if not path.exists():
                continue
            receipt = json.loads(path.read_text())
            assert not receipt['preflight'] and receipt['concurrency'] == concurrency
            assert receipt['warmups'] == 50 and receipt['timed_count'] == 400
            assert len(receipt['rows']) == 450
            assert [row['id'] for row in receipt['rows']] == list(range(450))
            samples[mode][repetition] = receipt['rows'][50:]

    results = {}
    for mode, (baseline, limits) in LIMITS.items():
        repetitions = samples[mode].keys() & samples[baseline].keys()
        timed = sorted(current['elapsed_ms'] - reference['elapsed_ms']
                       for repetition in repetitions
                       for current, reference in zip(samples[mode][repetition], samples[baseline][repetition], strict=True))
        measured = dict(median=median(timed), p95=timed[ceil(len(timed) * .95) - 1],
                        p99=timed[ceil(len(timed) * .99) - 1], maximum=timed[-1]) if timed else {}
        results[mode] = {'paired_repetitions': len(repetitions), 'paired_samples': len(timed),
                         'metrics': {metric: {'ms': measured.get(metric), 'limit_ms': limit,
                                              'published_gate_pass': measured[metric] <= limit
                                              if len(repetitions) == 5 else None}
                                     for metric, limit in limits.items()}}

    audit = [json.loads(file.read_text()) for file in sorted(root.glob('*.decisions.json'))]
    return {'runner_exit': int((root / 'exit.txt').read_text()), 'results': results,
            'arm_errors': {mode: {'samples': sum(map(len, arms.values())),
                                  'errors': sum(not row['ok'] for rows in arms.values() for row in rows)}
                           for mode, arms in samples.items()},
            'decision_receipts': len(audit), 'decision_totals': {
                key: sum(row[key] for row in audit)
                for key in ('expected', 'queued', 'completed', 'durable', 'journal_decisions', 'gaps')},
            'anchoring_finality': [json.loads(path.read_text()) for path in sorted(root.glob('*-anchoring.audit.json'))]}


root = Path(sys.argv[1])
with (root / 'evaluated-results.json').open('x', encoding='utf-8') as stream:
    json.dump(report_lane(root, int(sys.argv[2])), stream, indent=2)
    stream.write('\n')
