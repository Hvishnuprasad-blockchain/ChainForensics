"""Explicit launcher for the isolated V9 transaction firewall."""

import argparse
import os
import re
from pathlib import Path

from cf_v2.flags import MonitorMode, load_flags


def selected_mode(environment, enabled):
    flags = load_flags(environment)
    return MonitorMode.MONITOR if enabled and 'V2_TX_FIREWALL' not in environment else flags.tx_firewall


def monitor_app(path, environment, *, mode=MonitorMode.MONITOR):
    from cf_v2.tx_firewall.abi_registry import AbiRegistry
    from cf_v2.tx_firewall.decoder import fixed_hex
    from cf_v2.hash_provider import HashProvider
    from cf_v2.tx_firewall.journal import DecisionJournal
    from cf_v2.tx_firewall.proxy import Enrollment, LocalUpstream, MonitorProxy, read_json
    from cf_v2.tx_firewall.rules import RulePolicy

    with Path(path).open('rb') as config:
        raw = config.read(256 * 1024 + 1)
    if len(raw) > 256 * 1024:
        raise ValueError('Enrollment file exceeds its limit')
    data = read_json(raw)
    expected = {'deployment', 'chain_id', 'genesis', 'senders', 'managed', 'listen_port', 'upstream',
                'registry_version', 'registrations'}
    optional = {'rules', 'journal', 'principal'}
    if mode == MonitorMode.ENFORCE:
        optional.add('policy_ledger')
    if type(data) is not dict or not expected <= data.keys() or data.keys() - expected - optional:
        raise ValueError('Invalid enrollment fields')
    if not re.fullmatch(r'[a-zA-Z0-9_-]{1,64}', data['deployment']):
        raise ValueError('Invalid deployment identifier')
    port = data['listen_port']
    chain_id = data['chain_id']
    token = environment.get('CF_V9_CLIENT_TOKEN', '')
    if (type(port) is not int or not 1024 <= port <= 65535 or type(chain_id) is not int
            or not 0 < chain_id < 2**256 or not re.fullmatch(r'[A-Za-z0-9_-]{43,128}', token)):
        raise ValueError('Invalid port, chain ID or local client credential')
    if type(data['senders']) is not list or type(data['managed']) is not list:
        raise ValueError('Invalid sender enrollment')
    senders = frozenset(fixed_hex(sender, 20) for sender in data['senders'])
    managed = frozenset(fixed_hex(sender, 20) for sender in data['managed'])
    if (not senders or not managed <= senders or len(senders) != len(data['senders'])
            or len(managed) != len(data['managed'])):
        raise ValueError('Invalid sender enrollment')
    endpoint = data['upstream']
    match = re.fullmatch(r'http://127\.0\.0\.1:([0-9]{1,5})/?', endpoint)
    if not match or not 1024 <= int(match[1]) <= 65535 or int(match[1]) == port:
        raise ValueError('Invalid dedicated node endpoint')
    registry = AbiRegistry(data['registry_version'], data['registrations'])
    principal = data.get('principal', 'local-client')
    if not re.fullmatch(r'[a-zA-Z0-9_-]{1,64}', principal):
        raise ValueError('Invalid enrolled principal')
    enrollment = Enrollment(data['deployment'], chain_id, fixed_hex(data['genesis'], 32), senders,
                            managed, token.encode('ascii'), principal)
    try:
        policy = RulePolicy.load(data.get('rules'))
    except (ValueError, TypeError, AttributeError):
        policy = None
    journal_path = data.get('journal')
    journal = None
    if type(journal_path) is str and journal_path and '\x00' not in journal_path:
        journal = DecisionJournal(journal_path, enrollment, principal,
                                  HashProvider.from_flags(load_flags(environment)), mode=mode.value)
    args = (LocalUpstream(endpoint), enrollment, registry, f'127.0.0.1:{port}'.encode())
    if mode == MonitorMode.ENFORCE:
        return _enforce_app(args, data, environment, policy, journal), port
    return MonitorProxy(*args, policy=policy, journal=journal), port


def _enforce_app(args, data, environment, policy, journal):
    from cf_v2.tx_firewall.anchor import AnchorWorker, PolicyTransport
    from cf_v2.tx_firewall.decoder import fixed_hex
    from cf_v2.tx_firewall.enforce import JOURNAL_ERRORS, EnforceProxy, OwnerGrant, enrollment_digest

    if environment.get('CF_V9_DISPOSABLE_ENFORCE') != '1':
        raise ValueError('Disposable enforce enrollment required')
    grant = anchor = None
    grant_path = environment.get('CF_V9_OWNER_GRANT')
    public_key = environment.get('CF_V9_OWNER_PUBLIC_KEY')
    if grant_path and public_key:
        try:
            grant = OwnerGrant(grant_path, public_key, enrollment_digest(data))
        except ValueError:
            pass
    ledger = data.get('policy_ledger')
    writer_key = environment.get('CF_V9_POLICY_LEDGER_WRITER_KEY')
    if grant and grant.current() is not None and ledger and journal and writer_key:
        fields = {'address', 'abi', 'admin', 'writer', 'runtime_sha512'}
        if type(ledger) is not dict or ledger.keys() != fields:
            raise ValueError('Invalid enforce PolicyLedger enrollment')
        if fixed_hex(ledger['writer'], 20) in args[1].senders:
            raise ValueError('PolicyLedger writer must be separate from screened senders')
        try:
            transport = PolicyTransport(data['upstream'], writer_key, scope=journal.scope,
                                        algorithm=journal.provider.algorithm, **ledger)
            anchor = AnchorWorker(journal, transport)
        except JOURNAL_ERRORS:
            pass  # Preserve pass-through read RPC while screened dispatch is held.
    return EnforceProxy(*args, policy=policy, journal=journal, grant=grant, anchor=anchor)


def main(argv=None, environment=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--enable', action='store_true', help='Select monitor when no explicit mode was set')
    parser.add_argument('--enrollment', help='Path to a disposable local deployment enrollment JSON file')
    args = parser.parse_args(argv)
    env = os.environ if environment is None else environment
    try:
        mode = selected_mode(env, args.enable)
    except ValueError:
        parser.exit(2, 'Invalid V2 feature flag configuration.\n')
    if mode == MonitorMode.OFF:
        return 0
    if mode == MonitorMode.ENFORCE and env.get('CF_V9_DISPOSABLE_ENFORCE') != '1':
        parser.exit(2, 'Enforce unavailable: V9 authorization, policy execution and anchoring are incomplete.\n')
    if not args.enrollment:
        parser.error('The transaction firewall requires a local deployment enrollment')
    try:
        app, port = monitor_app(args.enrollment, env, mode=mode)
    except (OSError, TypeError, ValueError, AttributeError, RecursionError, ArithmeticError):
        parser.exit(2, 'Invalid or unavailable V9 local deployment enrollment.\n')

    import uvicorn

    from cf_v2.tx_firewall.loopback_http import LoopbackHTTPProtocol

    server = uvicorn.Server(uvicorn.Config(app, host='127.0.0.1', port=port, ws='none', http=LoopbackHTTPProtocol,
                                           lifespan='on', proxy_headers=False, access_log=False,
                                           limit_concurrency=256, backlog=64, timeout_keep_alive=5,
                                           timeout_graceful_shutdown=5, log_level='warning'))
    server.run()
    return 0 if server.started else 1


if __name__ == '__main__':
    raise SystemExit(main())
