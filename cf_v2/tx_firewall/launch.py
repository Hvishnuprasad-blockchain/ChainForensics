"""Explicit launcher for the isolated V9 monitor. Ordinary launch paths are unchanged."""

import argparse
import os
import re
from pathlib import Path

from cf_v2.flags import MonitorMode, load_flags


def selected_mode(environment, enabled):
    flags = load_flags(environment)
    return MonitorMode.MONITOR if enabled and 'V2_TX_FIREWALL' not in environment else flags.tx_firewall


def monitor_app(path, environment):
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
    if type(data) is not dict or not expected <= data.keys() or data.keys() - expected - {'rules', 'journal', 'principal'}:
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
                                  HashProvider.from_flags(load_flags(environment)))
    return MonitorProxy(LocalUpstream(endpoint), enrollment, registry, f'127.0.0.1:{port}'.encode(),
                        policy=policy, journal=journal), port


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
    if mode == MonitorMode.ENFORCE:
        parser.exit(2, 'Enforce unavailable: V9 authorization, policy execution and anchoring are incomplete.\n')
    if not args.enrollment:
        parser.error('Monitor requires a local deployment enrollment')
    try:
        app, port = monitor_app(args.enrollment, env)
    except (OSError, TypeError, ValueError, AttributeError, RecursionError, ArithmeticError):
        parser.exit(2, 'Invalid or unavailable V9 local deployment enrollment.\n')

    import uvicorn

    server = uvicorn.Server(uvicorn.Config(app, host='127.0.0.1', port=port, ws='none',
                                           lifespan='on', proxy_headers=False, access_log=False,
                                           limit_concurrency=256, backlog=64, timeout_keep_alive=5,
                                           timeout_graceful_shutdown=5, log_level='warning'))
    server.run()
    return 0 if server.started else 1


if __name__ == '__main__':
    raise SystemExit(main())
