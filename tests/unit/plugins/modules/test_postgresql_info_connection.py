# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import pytest

from ansible_collections.community.postgresql.plugins.module_utils import postgres
from ansible_collections.community.postgresql.plugins.module_utils.version import \
    LooseVersion
from ansible_collections.community.postgresql.plugins.modules import postgresql_info


class FakeConnection(object):
    def cursor(self, **kwargs):
        return 'cursor'

    def close(self):
        pass


class FakeModule(object):
    def __init__(self, **params):
        # Defaults of the module options, as AnsibleModule sets them.
        self.params = dict(
            (name, spec.get('default'))
            for name, spec in postgres.postgres_common_argument_spec().items()
        )
        self.params['login_db'] = None
        self.params.update(params)
        self.warnings = []

    def warn(self, msg):
        self.warnings.append(msg)


@pytest.fixture
def connections(monkeypatch):
    """Record the parameters of every connection attempt.

    Only the driver is replaced: get_conn_params() runs unchanged, so the
    tests cover how it merges connect_params with the requested database.
    """
    attempts = []

    def fake_connect_to_db(module, conn_params, fail_on_conn=True):
        attempts.append(dict(conn_params))
        return FakeConnection(), None

    monkeypatch.setattr(postgresql_info, 'ensure_required_libs', lambda module: None)
    monkeypatch.setattr(postgresql_info, 'pg_cursor_args', {})
    monkeypatch.setattr(postgresql_info, 'connect_to_db', fake_connect_to_db)
    return attempts


@pytest.mark.parametrize("psycopg_version,db_key", [
    ("2.5.1", "database"),
    ("2.9.0", "dbname"),
    ("3.1.0", "dbname"),
])
@pytest.mark.parametrize("params", [
    {},
    {'login_db': 'postgres'},
    {'connect_params': {'dbname': 'postgres'}},
    {'connect_params': {'database': 'postgres'}},
    {'login_db': 'postgres', 'connect_params': {'dbname': 'postgres', 'connect_timeout': 30}},
])
def test_reconnect_uses_the_requested_database(monkeypatch, connections,
                                               psycopg_version, db_key, params):
    monkeypatch.setattr(postgres, 'PSYCOPG_VERSION', LooseVersion(psycopg_version))
    module = FakeModule(login_host='db.example.org', **params)

    db_conn = postgresql_info.PgDbConn(module)
    db_conn.connect()
    db_conn.reconnect('acme')
    db_conn.reconnect('other')

    for attempt, expected in zip(connections[1:], ('acme', 'other')):
        assert attempt[db_key] == expected
        assert set(attempt) & set(('dbname', 'database')) == set([db_key])
        assert attempt['host'] == 'db.example.org'
        for key, value in params.get('connect_params', {}).items():
            if key not in ('dbname', 'database'):
                assert attempt[key] == value
    # reconnect() leaves the module parameters unchanged.
    assert module.params['login_db'] == params.get('login_db')


@pytest.mark.parametrize("params,expected", [
    ({}, None),
    ({'login_db': 'postgres'}, 'postgres'),
    ({'connect_params': {'dbname': 'acme'}}, 'acme'),
])
def test_connect_without_dbname_keeps_the_parameters(monkeypatch, connections, params, expected):
    monkeypatch.setattr(postgres, 'PSYCOPG_VERSION', LooseVersion("2.9.0"))

    postgresql_info.PgDbConn(FakeModule(login_host='db.example.org', **params)).connect()

    assert connections[0].get('dbname') == expected
    assert connections[0]['host'] == 'db.example.org'
