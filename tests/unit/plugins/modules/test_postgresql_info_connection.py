# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import pytest

from ansible_collections.community.postgresql.plugins.modules import postgresql_info


class FakeConnection(object):
    def cursor(self, **kwargs):
        return 'cursor'

    def close(self):
        pass


class FakeModule(object):
    def __init__(self, params):
        self.params = params


@pytest.fixture
def connections(monkeypatch):
    """Record the parameters of every connection attempt."""
    attempts = []

    def fake_connect_to_db(module, conn_params, fail_on_conn=True):
        attempts.append(dict(conn_params))
        return FakeConnection(), None

    monkeypatch.setattr(postgresql_info, 'ensure_required_libs', lambda module: None)
    monkeypatch.setattr(postgresql_info, 'pg_cursor_args', {})
    monkeypatch.setattr(postgresql_info, 'connect_to_db', fake_connect_to_db)
    return attempts


@pytest.mark.parametrize(
    "connect_params",
    [
        {},
        {'dbname': 'postgres'},
        {'database': 'postgres'},
        {'dbname': 'postgres', 'connect_timeout': 30},
    ],
)
def test_reconnect_uses_the_requested_database(monkeypatch, connections, connect_params):
    conn_params = {'host': 'db.example.org', 'dbname': 'postgres'}
    conn_params.update(connect_params)
    monkeypatch.setattr(postgresql_info, 'get_conn_params',
                        lambda module, params, warn_db_default: dict(conn_params))

    db_conn = postgresql_info.PgDbConn(FakeModule({'connect_params': connect_params}))
    db_conn.connect()
    db_conn.reconnect('acme')

    assert connections[1]['dbname'] == 'acme'
    assert 'database' not in connections[1]
    assert connections[1]['host'] == 'db.example.org'
    for key, value in connect_params.items():
        if key not in ('dbname', 'database'):
            assert connections[1][key] == value


def test_connect_without_dbname_keeps_the_parameters(monkeypatch, connections):
    conn_params = {'host': 'db.example.org', 'dbname': 'postgres'}
    monkeypatch.setattr(postgresql_info, 'get_conn_params',
                        lambda module, params, warn_db_default: dict(conn_params))

    postgresql_info.PgDbConn(FakeModule({})).connect()

    assert connections == [conn_params]
