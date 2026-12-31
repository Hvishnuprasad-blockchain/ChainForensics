"""One retained 100-sequence V9 stateful seed using disposable journals."""

import argparse
import json
from collections import Counter, deque
from pathlib import Path
from random import Random
from tempfile import TemporaryDirectory
from time import monotonic

from cf_v2.tx_firewall.anchor import AnchorWorker
from cf_v2.tx_firewall.approval import ApprovalError
from cf_v2.tx_firewall.rate_limit import WINDOW_NS
from cf_v2.tx_firewall.rules import RulePolicy, evaluate
from tests_v2.test_v9_approval import APPROVER, OPERATOR, proposal, records, system
from tests_v2.test_v9_journal import record, worker
from tests_v2.test_v9_rules import NATIVE, SOURCE, SPENDER, TX, call, policy_config

SEEDS = tuple(range(91701, 91709))
APPROVAL_FAULTS = ('expired', 'revision', 'missing', 'actor', 'display')
ANCHOR_FAULTS = ('outage', 'lost_ack', 'lease', 'restart')


def approval_reject(operation):
    try:
        return operation()
    except ApprovalError as error:
        return error.reason


def sequence(directory, signature):
    delays, rate_limit, clock_fault, fault, anchor_fault, amounts = signature
    counted = Counter()

    def check(label, operation, expected):
        actual = operation()
        assert actual == expected, (label, actual, expected)
        counted[label] += 1

    rate = worker.__wrapped__(directory / 'rate')
    policy = RulePolicy.load(policy_config(rate_limit=rate_limit))
    window = deque()
    for index, delta in enumerate(delays):
        if index == 5 and clock_fault:
            if clock_fault == 'rollback':
                rate.now[0] -= 1
            else:
                rate.journal.elapsed_clock = lambda: rate.now[0] - 10 * WINDOW_NS

            def rejected_clock():
                row = rate.journal.append({'correlation': f'rate-{index}'}, policy, TX, NATIVE, source=SOURCE)
                return row['rate_count'], 'RATE_CLOCK_UNSAFE' in row['faults']

            check(f'rate_{clock_fault}', rejected_clock, (None, True))
            continue
        rate.now[0] += delta
        stamp = rate.now[0]
        while window and window[0] <= stamp - WINDOW_NS:
            window.popleft()
        window.append(stamp)

        def result():
            row = rate.journal.append({'correlation': f'rate-{index}'}, policy, TX, NATIVE, source=SOURCE)
            return row['rate_count'], row['recommendation'], row['enforcement_outcome']

        check('rate_window', result, (len(window), 'block' if len(window) > rate_limit else 'allow', 'observed_only'))
    assert rate.journal.verify()[0] == 6

    approvals = system.__wrapped__(directory / 'approval')
    flow = approvals.workflow
    identity, display = proposal(flow)
    counted['proposal'] += 1
    check('issue_actor_fence', lambda: approval_reject(lambda: flow.issue(identity, OPERATOR, display)),
          'APPROVER_UNAUTHORIZED')
    token = flow.issue(identity, APPROVER, display)['token']
    counted['issue'] += 1
    actor, view = APPROVER, display
    original = approvals.projection.record
    if fault == 'expired':
        approvals.now[0] += 300
    elif fault == 'revision':
        approvals.projection.record = original | {'revision_id': 'qualification-stale'}
    elif fault == 'missing':
        approvals.projection.healthy = False
    elif fault == 'actor':
        actor = OPERATOR
    elif fault == 'display':
        view += 'bad'
    expected = dict(expired='TOKEN_EXPIRED', revision='EVIDENCE_STALE', missing='EVIDENCE_MISSING',
                    actor='APPROVER_UNAUTHORIZED', display='DISPLAY_MISMATCH')[fault]
    check(f'approval_{fault}', lambda: approval_reject(lambda: flow.confirm(identity, actor, view, token)), expected)
    check('reject_without_consumption', lambda: sum(row['action'] == 'approval_consumed'
                                                   for row in records(approvals)), 0)
    approvals.projection.record = original
    approvals.projection.healthy = True
    if fault == 'expired':
        token = flow.issue(identity, APPROVER, display)['token']
    check('approval_consume', lambda: (lambda r: (r['status'], r['execution']))(
        flow.confirm(identity, APPROVER, display, token)), ('consumed', 'disabled'))
    check('approval_replay', lambda: approval_reject(lambda: flow.confirm(identity, APPROVER, display, token)),
          'APPROVAL_ALREADY_CONSUMED')
    check('approval_exactly_once', lambda: sum(row['action'] == 'approval_consumed'
                                              for row in records(approvals)), 1)

    chain = worker.__wrapped__(directory / 'anchor')
    check('local_accept', lambda: record(chain, critical=True)['anchor_status'], 'unanchored')
    service = chain.worker
    if anchor_fault == 'lease':
        with service._lease():
            check('anchor_lease', service.step, 'unavailable')
    elif anchor_fault == 'outage':
        chain.chain.down = True
        check('anchor_outage', service.step, 'degraded')
        chain.chain.down = False
    check('anchor_prepare', service.step, 'prepared')
    service = AnchorWorker(chain.journal, chain.chain)
    if anchor_fault == 'restart':
        check('anchor_restart', lambda: service.health()['states'], {'prepared': 1})
    if anchor_fault == 'lost_ack':
        chain.chain.lose_reply = True
        check('anchor_lost_ack', service.step, 'degraded')
    else:
        check('anchor_submit', service.step, 'submitted')
    check('anchor_include', service.step, 'included')
    chain.chain.height += 2
    check('anchor_finalize', service.step, 'finalized')
    check('anchor_idle', service.step, 'idle')
    check('anchor_one_canonical', lambda: (service.health()['states'], chain.chain.sent),
          ({'finalized': 1}, ['fixture-1']))
    if anchor_fault == 'lost_ack':
        check('anchor_no_pending', lambda: service.health()['pending'], 0)

    fw03 = RulePolicy.load(policy_config(allow={'spender': [SPENDER]}))
    for index, amount in enumerate(amounts):
        typed = (call('erc20', 'approve', spender=SPENDER, amount=amount) if index == 0
                 else call('erc20', 'increaseAllowance', spender=SPENDER, increment=amount))
        check('fw03_allowlisted', lambda: evaluate(fw03, TX, typed, allowance=amount,
                                                  rate_count=1).recommendation, 'allow')
    assert sum(counted.values()) == 24, counted
    return counted


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('seed', type=int, choices=SEEDS)
    parser.add_argument('--preflight', action='store_true')
    args = parser.parse_args()
    rng = Random(args.seed)
    fingerprints = set()
    totals = Counter()
    start = monotonic()
    with TemporaryDirectory(prefix='cf-v9-stateful-') as workspace:
        for index in range(10 if args.preflight else 100):
            signature = (
                tuple(rng.choice((0, 1, WINDOW_NS // 2, WINDOW_NS - 1, WINDOW_NS, WINDOW_NS + 1)) for _ in range(6)),
                rng.randint(1, 5), ('', 'rollback', 'forward_jump')[index % 3],
                APPROVAL_FAULTS[index % len(APPROVAL_FAULTS)],
                ANCHOR_FAULTS[(index + args.seed) % len(ANCHOR_FAULTS)],
                (rng.randrange(2**256), rng.randrange(2**256)),
            )
            if signature in fingerprints:
                raise AssertionError('Generated a duplicate sequence')
            home = Path(workspace) / str(index)
            for lane in ('rate', 'approval', 'anchor'):
                (home / lane).mkdir(parents=True)
            totals.update(sequence(home, signature))
            fingerprints.add(signature)
    report = {'seed': args.seed, 'elapsed_seconds': monotonic()-start, 'preflight': args.preflight,
              'sequences': len(fingerprints), 'observed_operations': sum(totals.values()),
              'credited_operations': 0 if args.preflight else sum(totals.values()), 'operations': dict(totals)}
    if not args.preflight:
        report['sequences_inputs'] = sorted(fingerprints)
    print(json.dumps(report, sort_keys=True))
    return int(report['elapsed_seconds'] > 120)


if __name__ == '__main__':
    raise SystemExit(main())

