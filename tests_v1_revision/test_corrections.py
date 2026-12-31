"""Targeted checks for the owner-authorized corrected V1 baseline."""

import os
import subprocess
import sys
from unittest.mock import Mock

import pytest


@pytest.mark.parametrize("connection_error", [False, True])
def test_rpc_probe_tolerates_unavailable_endpoints(monkeypatch, caplog, connection_error):
    from chainforensics.simulator import service

    client = Mock()
    if connection_error:
        client.is_connected.side_effect = OSError("RPC unavailable")
    else:
        client.is_connected.return_value = False
    web3 = Mock(return_value=client)
    monkeypatch.setattr(service, "Web3", web3)
    monkeypatch.setenv("CHAINFORENSIS_RPC_URL", "http://127.0.0.1:8545")

    result = service.get_sepolia_network_status()

    assert result["connected"] is False
    assert client.is_connected.call_count > 1
    assert ("Error probing blockchain status: RPC unavailable" in caplog.text) is connection_error


@pytest.mark.parametrize("startup", ["database", "api"])
def test_startup_creates_both_sqlalchemy_tables(tmp_path, startup):
    commands = {
        "database": "from chainforensics.database.database import init_db; init_db()",
        "api": "from chainforensics.api.main import app",
    }
    env = dict(os.environ, PYTHON_DOTENV_DISABLED="1",
               CHAINFORENSIS_DATABASE_URL=f"sqlite:///{(tmp_path / 'startup.db').as_posix()}")
    result = subprocess.run(
        [sys.executable, "-c", commands[startup] + "\n"
         "from sqlalchemy import inspect\n"
         "from chainforensics.database.database import engine\n"
         "assert {'incidents', 'prevented_attacks'} <= set(inspect(engine).get_table_names())\n"],
        env=env, capture_output=True, text=True, timeout=30,
    )
    assert result.returncode == 0, result.stderr
