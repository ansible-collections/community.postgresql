# Copyright: (c) 2025, Andrew Klychkov (@Andersson007) <andrew.a.klychkov@gmail.com>
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import pytest

from ansible_collections.community.postgresql.plugins.modules import postgresql_alter_system
from ansible_collections.community.postgresql.plugins.modules.postgresql_alter_system import (
    build_value_class,
    check_pg_version,
    check_problematic_params,
    convert_ret_vals,
    normalize_bool_val,
    param_is_guc_list_quote,
    PgParam,
    str_contains_float,
    to_float,
    to_int,
    ValueBool,
    ValueEnum,
    ValueInt,
    ValueMem,
    ValueReal,
    ValueString,
    ValueTime,
)


@pytest.fixture(scope='function')
def m_ansible_module():
    """Return an object of dummy AnsibleModule class
    that emulates some of its methods we need.
    """
    class DummyAnsibleModule():
        def __init__(self):
            self.err_msg = None
            self.warn_msg = None

        def fail_json(self, msg):
            self.err_msg = msg

        def warn(self, msg):
            self.warn_msg = msg

    return DummyAnsibleModule()


@pytest.mark.parametrize('_input,expected', [
    ('1', 1),
    ('01', 1),
]
)
def test_to_int(m_ansible_module, _input, expected):
    assert to_int(m_ansible_module, _input) == expected


@pytest.mark.parametrize('_input,err_msg', [
    ('1.0', 'Value 1.0 cannot be converted to int'),
    ('blah', 'Value blah cannot be converted to int'),
]
)
def test_to_int_fail(m_ansible_module, _input, err_msg):
    to_int(m_ansible_module, _input)
    assert m_ansible_module.err_msg == err_msg


@pytest.mark.parametrize('_input,expected', [
    ('1', False),
    ('100', False),
    ('blah', False),
    ('0.1', True),
    ('1.1', True),
    ('0.0000001', True),
]
)
def test_str_contains_float(_input, expected):
    assert str_contains_float(_input) == expected


@pytest.mark.parametrize('_input,expected', [
    (
        {
            "boot_val": "try",
            "setting": "try",
            "context": "sighup",
            "enumvals": [
                "off",
                "on",
                "try"
            ],
            "max_val": None,
            "min_val": None,
            "unit": None,
            "vartype": "enum"
        },
        {
            "boot_val": "try",
            "setting": "try",
            "context": "sighup",
            "enumvals": [
                "off",
                "on",
                "try"
            ],
            "max_val": None,
            "min_val": None,
            "unit": None,
            "vartype": "enum"
        },
    ),
    (
        {
            "boot_val": "test",
            "setting": "test",
            "context": "sighup",
            "enumvals": None,
            "max_val": None,
            "min_val": None,
            "unit": None,
            "vartype": "string"
        },
        {
            "boot_val": "test",
            "setting": "test",
            "context": "sighup",
            "enumvals": None,
            "max_val": None,
            "min_val": None,
            "unit": None,
            "vartype": "string"
        },
    ),
    (
        {
            "boot_val": "0",
            "setting": "1",
            "context": "sighup",
            "enumvals": None,
            "max_val": "100",
            "min_val": "0",
            "unit": None,
            "vartype": "integer"
        },
        {
            "boot_val": 0,
            "setting": 1,
            "context": "sighup",
            "enumvals": None,
            "max_val": 100,
            "min_val": 0,
            "unit": None,
            "vartype": "integer"
        },
    ),
    (
        {
            "boot_val": "0.1",
            "setting": "0.1",
            "context": "sighup",
            "enumvals": None,
            "max_val": "1",
            "min_val": "0",
            "unit": None,
            "vartype": "real"
        },
        {
            "boot_val": 0.1,
            "setting": 0.1,
            "context": "sighup",
            "enumvals": None,
            "max_val": 1,
            "min_val": 0,
            "unit": None,
            "vartype": "real"
        },
    ),
]
)
def test_convert_ret_vals(_input, expected):
    assert convert_ret_vals(_input) == expected


@pytest.mark.parametrize('_input,warn_msg', [
    (130000, 'PostgreSQL version 140000 is supported, but 130000 is used. '
             'Before filing a bug report, please run your task on a supported version of PostgreSQL.'),
    (140000, None),
    (150000, None),
]
)
def test_check_pg_version(m_ansible_module, _input, warn_msg):
    check_pg_version(m_ansible_module, _input)
    assert m_ansible_module.warn_msg == warn_msg


@pytest.mark.parametrize('param_input,value_input,err_msg', [
    ('work_mem', '1024', None),
    ('shared_preload_libraries', 'pg_stat_statements', None),
    ('shared_preload_libraries', '', 'Due to a PostgreSQL bug in resetting shared_preload_libraries '
                                     'with ALTER SYSTEM SET, setting it as an empty string '
                                     'is not supported by the module to avoid crashes. '
                                     'Use `value: _RESET` instead. '
                                     'If you think the bug has been fixed, please let us know.'),
]
)
def test_check_problematic_params(m_ansible_module, param_input, value_input, err_msg):
    check_problematic_params(m_ansible_module, param_input, value_input)
    assert m_ansible_module.err_msg == err_msg


@pytest.mark.parametrize('_input,expected', [
    ('blah', 'blah'),
    ('', ''),
    ('o', 'o'),
    ('try', 'try'),
    ('True', 'on'),
    ('False', 'off'),
    ('true', 'on'),
    ('TRUE', 'on'),
    ('t', 'on'),
    ('yes', 'on'),
    ('y', 'on'),
    ('on', 'on'),
    ('ON', 'on'),
    ('1', 'on'),
    ('false', 'off'),
    ('f', 'off'),
    ('no', 'off'),
    ('n', 'off'),
    ('off', 'off'),
    ('of', 'off'),
    ('OFF', 'off'),
    ('0', 'off'),
    # PostgreSQL rejects booleans with surrounding spaces
    (' on', ' on'),
    ('off ', 'off '),
]
)
def test_normalize_bool_val(_input, expected):
    assert normalize_bool_val(_input) == expected


@pytest.mark.parametrize('param_name,value,unit,vartype,pg_ver,expected_class_type', [
    ('negative_param', '-1', None, 'real', None, ValueInt),
    ('negative_param', '-1', None, 'integer', None, ValueInt),
    ('time_param', '1', 'min', 'integer', None, ValueTime),
    ('time_param', '1', 's', 'real', None, ValueTime),
    ('time_param', '0.5', 'ms', 'real', None, ValueTime),
    ('time_param', '1', 'ms', 'whatever', None, ValueTime),
    ('int_param', '1', 'B', 'integer', None, ValueMem),
    ('int_param', '1', 'kB', 'integer', None, ValueMem),
    ('int_param', '1', '8kB', 'integer', None, ValueMem),
    ('int_param', '1', 'MB', 'integer', None, ValueMem),
    ('int_param', '1', None, 'integer', None, ValueInt),
    ('bool_param', 'on', None, 'bool', None, ValueBool),
    ('real_param', '1', None, 'real', None, ValueReal),
    ('string_param', 'value', None, 'string', 140000, ValueString),
    ('enum_param', 'value', None, 'enum', None, ValueEnum),
]
)
def test_build_value_class(m_ansible_module, param_name, value, unit, vartype, pg_ver, expected_class_type):
    obj = build_value_class(m_ansible_module, param_name, value, unit, vartype, pg_ver)
    assert isinstance(obj, expected_class_type)


@pytest.mark.parametrize('value,expected_normalized', [
    ('on', 'on'),
    ('off', 'off'),
    ('True', 'on'),
    ('False', 'off'),
]
)
def test_value_bool(m_ansible_module, value, expected_normalized):
    obj = ValueBool(m_ansible_module, "param", value, None)
    assert obj.normalized == expected_normalized


@pytest.mark.parametrize('value,expected_normalized', [
    ('try', 'try'),
    ('WARNING', 'warning'),
    ('Replica', 'replica'),
    ('True', 'on'),
    ('False', 'off'),
    ('ON', 'on'),
    # Boolean prefixes are not valid enum values: ALTER SYSTEM rejects them
    ('t', 't'),
    ('y', 'y'),
    ('of', 'of'),
    ('n', 'n'),
]
)
def test_value_enum(m_ansible_module, value, expected_normalized):
    obj = ValueEnum(m_ansible_module, "param", value, None)
    assert obj.normalized == expected_normalized


@pytest.mark.parametrize('value,expected_normalized', [
    ('1', 1),
    ('-1', -1),
]
)
def test_value_int(m_ansible_module, value, expected_normalized):
    obj = ValueInt(m_ansible_module, 'param', value, None)
    assert obj.normalized == expected_normalized


@pytest.mark.parametrize('value,expected_normalized', [
    ('-1', -1),
    ('2ms', 2),
    ('20ms', 20),
    ('0.025', 0.025),
    ('1', 1),
    ('1.0', 1),
    ('1.50', 1.5),
    ('0.00001', 0.00001),
    ('1e-05', 0.00001),
    ('1.79769e+308', 1.79769e+308),
    ('0.123456789', 0.123457),
]
)
def test_value_real(m_ansible_module, value, expected_normalized):
    obj = ValueReal(m_ansible_module, 'param', value, None)
    assert obj.normalized == expected_normalized


@pytest.mark.parametrize('value,expected', [
    ('1', 1.0),
    ('1.5', 1.5),
    ('1e-05', 0.00001),
]
)
def test_to_float(m_ansible_module, value, expected):
    assert to_float(m_ansible_module, value) == expected


def test_to_float_fail(m_ansible_module):
    to_float(m_ansible_module, 'blah')
    assert m_ansible_module.err_msg == 'Value blah cannot be converted to float'


# Whatever you pass, the class always returns a normalized value in bytes
@pytest.mark.parametrize('value,default_unit,expected_normalized', [
    ('1024', 'B', 1024),
    ('1024B', 'B', 1024),
    ('1kB', 'B', 1024),
    ('1', 'kB', 1024),
    ('1', '8kB', 8192),
    ('1', 'MB', 1048576),
    ('1MB', 'MB', 1048576),
    ('1024MB', 'MB', 1073741824),
    ('1MB', 'B', 1048576),
    ('1MB', 'kB', 1048576),
    ('1MB', '8kB', 1048576),
    ('1GB', 'B', 1073741824),
    ('1TB', 'MB', 1099511627776),
    # Fractional values are accepted
    ('1.5MB', 'kB', 1572864),
    ('0.5GB', 'MB', 536870912),
    ('1.5', 'MB', 2097152),
    # Rounded to a whole number of the unit of the parameter
    ('1001kB', '8kB', 1024000),
    ('1020kB', '8kB', 1048576),
    ('1500B', 'kB', 1024),
    # With a unit, rounded first to a multiple of the next smaller unit
    ('1.0001GB', 'kB', 1073741824),
    ('1001.4999kB', 'kB', 1026048),
    ('1001.4999', 'kB', 1025024),
    ('1003.9999kB', '8kB', 1032192),
]
)
def test_value_mem(m_ansible_module, value, default_unit, expected_normalized):
    obj = ValueMem(m_ansible_module, 'param', value, default_unit, None)
    assert obj.normalized == expected_normalized


# Whatever you pass, the class always returns a normalized value in microseconds
@pytest.mark.parametrize('value,default_unit,expected_normalized', [
    ('1', 'us', 1),
    ('1us', 'us', 1),
    ('1', 'ms', 1000),
    ('1ms', 'ms', 1000),
    ('1s', 'ms', 1000000),
    ('1min', 'ms', 60000000),
    ('1h', 'ms', 3600000000),
    ('1d', 'ms', 86400000000),
    ('1', 's', 1000000),
    ('1ms', 's', 0),
    ('1s', 's', 1000000),
    ('1min', 's', 60000000),
    ('1h', 's', 3600000000),
    ('1d', 's', 86400000000),
    ('1', 'min', 60000000),
    ('1min', 'min', 60000000),
    ('1ms', 'min', 0),
    ('1s', 'min', 0),
    ('1h', 'min', 3600000000),
    ('1d', 'min', 86400000000),
    # Fractional values are accepted
    ('1.5min', 's', 90000000),
    ('1.5s', 'ms', 1500000),
    ('0.5h', 'min', 1800000000),
    # Rounded to a whole number of the unit of the parameter
    ('1500ms', 's', 2000000),
    ('1400ms', 's', 1000000),
    ('90s', 'min', 120000000),
    ('-1', 's', -1),
    # With a unit, rounded first to a multiple of the next smaller unit
    ('1.4999min', 'ms', 90000000),
    ('1.4999', 's', 1000000),
]
)
def test_value_time(m_ansible_module, value, default_unit, expected_normalized):
    obj = ValueTime(m_ansible_module, 'param', value, default_unit, None)
    assert obj.normalized == expected_normalized


# Time parameters of type real, such as vacuum_cost_delay, accept fractional values
@pytest.mark.parametrize('value,default_unit,expected_normalized', [
    ('0.5', 'ms', 500),
    ('0.5ms', 'ms', 500),
    ('500us', 'ms', 500),
    ('2.5', 'ms', 2500),
    ('2', 'ms', 2000),
    ('1e-05', 'ms', 0.01),
    ('0.0001234567', 'ms', 0.123457),
    ('-1', 'ms', -1),
]
)
def test_value_time_real(m_ansible_module, value, default_unit, expected_normalized):
    obj = ValueTime(m_ansible_module, 'param', value, default_unit, None, is_real=True)
    assert obj.normalized == pytest.approx(expected_normalized)


MEM_UNITS = ValueMem.UNITS
MEM_SIZES = ValueMem.UNIT_TO_BYTES
TIME_UNITS = ValueTime.UNITS
TIME_SIZES = ValueTime.UNIT_TO_MICROSECONDS


@pytest.mark.parametrize('num_value,unit,param_unit,has_unit,is_real,units,sizes,expected', [
    # Without a unit: only the final rounding, halves to even
    (2.5, 'kB', 'kB', False, False, MEM_UNITS, MEM_SIZES, 2),
    (3.5, 'kB', 'kB', False, False, MEM_UNITS, MEM_SIZES, 4),
    (0.123456789, 'ms', 'ms', False, True, TIME_UNITS, TIME_SIZES, 0.123457),
    # With a unit: first to a multiple of the next smaller unit
    (1.0001, 'GB', 'kB', True, False, MEM_UNITS, MEM_SIZES, 1048576),
    (1001.4999, 'kB', 'kB', True, False, MEM_UNITS, MEM_SIZES, 1002),
    (1003.9999, 'kB', '8kB', True, False, MEM_UNITS, MEM_SIZES, 126),
    (1001, 'kB', '8kB', True, False, MEM_UNITS, MEM_SIZES, 125),
    (1.4999, 'min', 'ms', True, False, TIME_UNITS, TIME_SIZES, 90000),
    (1500, 'ms', 's', True, False, TIME_UNITS, TIME_SIZES, 2),
    (1.0004, 'ms', 'ms', True, True, TIME_UNITS, TIME_SIZES, 1.0),
    # The smallest unit has no smaller one
    (1500.4, 'B', 'kB', True, False, MEM_UNITS, MEM_SIZES, 1),
    (500.4, 'us', 'ms', True, True, TIME_UNITS, TIME_SIZES, 0.5004),
]
)
def test_to_param_unit(num_value, unit, param_unit, has_unit, is_real, units, sizes, expected):
    result = postgresql_alter_system.to_param_unit(num_value, unit, param_unit, has_unit, is_real, units, sizes)
    assert result == expected
    assert isinstance(result, float if is_real else int)


@pytest.mark.parametrize('value', [
    ('B'),
    ('1PB'),
    ('blah'),
]
)
def test_value_mem_fail(m_ansible_module, value):
    obj = None
    try:
        obj = ValueMem(m_ansible_module, 'param', value, 'does not matter', None)
    except Exception:
        if obj:  # To use it somehow to avoid tox errors in CI
            pass
        pass

    assert 'invalid value for parameter' in m_ansible_module.err_msg


@pytest.mark.parametrize('value', [
    ('B'),
    ('1PB'),
    ('blah'),
]
)
def test_value_time_fail(m_ansible_module, value):
    obj = None
    try:
        obj = ValueTime(m_ansible_module, 'param', value, 'does not matter', None)
    except Exception:
        if obj:  # To use it somehow to avoid tox error in CI
            pass
        pass

    assert 'invalid value for parameter' in m_ansible_module.err_msg


@pytest.mark.parametrize('param_name,value,expected_normalized', [
    ('local_preload_libraries', 'value1', 'value1'),
    ('local_preload_libraries', 'value1,value2,value3', 'value1, value2, value3'),
    ('local_preload_libraries', '"value1", "value2", "value3"', 'value1, value2, value3'),
    ('search_path', 'value1', 'value1'),
    ('search_path', 'value1,value2,value3', 'value1, value2, value3'),
    ('search_path', '"value1", "value2", "value3"', 'value1, value2, value3'),
    ('session_preload_libraries', 'value1', 'value1'),
    ('session_preload_libraries', 'value1,value2,value3', 'value1, value2, value3'),
    ('session_preload_libraries', '"value1", "value2", "value3"', 'value1, value2, value3'),
    ('shared_preload_libraries', 'value1', 'value1'),
    ('shared_preload_libraries', 'value1,value2,value3', 'value1, value2, value3'),
    ('shared_preload_libraries', '"value1", "value2", "value3"', 'value1, value2, value3'),
    ('temp_tablespaces', 'value1', 'value1'),
    ('temp_tablespaces', 'value1,value2,value3', 'value1, value2, value3'),
    ('temp_tablespaces', '"value1", "value2", "value3"', 'value1, value2, value3'),
    ('unix_socket_directories', 'value1', 'value1'),
    ('unix_socket_directories', 'value1,value2,value3', 'value1, value2, value3'),
    ('unix_socket_directories', '"value1", "value2", "value3"', 'value1, value2, value3'),
    ('output_plugin_libraries', 'value1,value2,value3', 'value1, value2, value3'),
    ('output_plugin_libraries', '"value1", "value2", "value3"', 'value1, value2, value3'),
    ('param', 'value', 'value'),
]
)
def test_value_string(m_ansible_module, param_name, value, expected_normalized):
    obj = ValueString(m_ansible_module, param_name, value, None, 140000)
    assert obj.normalized == expected_normalized


@pytest.mark.parametrize('pg_ver,name,expected', [
    (140000, 'output_plugin_libraries', True),
    (170000, 'output_plugin_libraries', True),
    (180000, 'output_plugin_libraries', True),
    (170000, 'oauth_validator_libraries', False),
    (180000, 'oauth_validator_libraries', True),
    (190000, 'oauth_validator_libraries', True),
    (180000, 'search_path', True),
    (180000, 'log_destination', False),
]
)
def test_param_is_guc_list_quote(pg_ver, name, expected):
    assert param_is_guc_list_quote(pg_ver, name) is expected


@pytest.fixture
def m_pg_cursor(mocker, monkeypatch):
    cursor = mocker.MagicMock()
    cursor.fetchall.return_value = [{
        'setting': 'off', 'reset_val': 'off', 'unit': None, 'context': 'user', 'vartype': 'string',
        'pending_restart': False, 'source': 'default',
    }]
    monkeypatch.setattr(postgresql_alter_system, 'executed_queries', [])
    return cursor


PENDING_ATTRS = {
    'setting': '', 'reset_val': '', 'unit': None, 'context': 'postmaster', 'vartype': 'string',
    'pending_restart': True, 'source': 'default',
}


def test_pg_param_set_pending_restart_idempotent(m_ansible_module, m_pg_cursor):
    m_pg_cursor.fetchall.side_effect = [
        [dict(PENDING_ATTRS)],
        [{'setting': 'pg_stat_statements, pgcrypto'}],
    ]
    param = PgParam(m_ansible_module, m_pg_cursor, 'shared_preload_libraries', 140000)
    assert 'pg_file_settings' in m_pg_cursor.execute.call_args[0][0]
    m_pg_cursor.reset_mock()

    assert param.set('pg_stat_statements,pgcrypto') is False
    assert postgresql_alter_system.executed_queries == []
    m_pg_cursor.execute.assert_not_called()


def test_pg_param_set_pending_restart_changed(m_ansible_module, m_pg_cursor):
    m_pg_cursor.fetchall.side_effect = [
        [dict(PENDING_ATTRS)],
        [{'setting': 'pg_stat_statements'}],
    ]
    param = PgParam(m_ansible_module, m_pg_cursor, 'shared_preload_libraries', 140000)

    assert param.set('pg_stat_statements,pgcrypto') is True


def test_pg_param_set_pending_restart_no_access(m_ansible_module, m_pg_cursor):
    m_pg_cursor.fetchall.side_effect = [[dict(PENDING_ATTRS)], Exception('permission denied')]
    param = PgParam(m_ansible_module, m_pg_cursor, 'shared_preload_libraries', 140000)

    assert param.init_value.normalized == ''
    assert param.set('pg_stat_statements') is True


# work_mem set to 64MB with ALTER ROLE ... SET for the role the module connects as
SESSION_ATTRS = {
    'setting': '65536', 'reset_val': '65536', 'unit': 'kB', 'context': 'user', 'vartype': 'integer',
    'boot_val': '4096', 'pending_restart': False, 'source': 'user',
}


@pytest.mark.parametrize('source', ['global', 'database', 'user', 'database user', 'client', 'session'])
def test_pg_param_session_value_compares_with_file_value(m_ansible_module, m_pg_cursor, source):
    m_pg_cursor.fetchall.side_effect = [
        [dict(SESSION_ATTRS, source=source)],
        [{'setting': '8MB'}],
    ]
    param = PgParam(m_ansible_module, m_pg_cursor, 'work_mem', 140000)
    assert 'pg_file_settings' in m_pg_cursor.execute.call_args[0][0]

    assert param.init_value.normalized == 8 * 1024 * 1024
    assert param.set('64MB') is True
    assert param.set('8MB') is False


def test_pg_param_session_value_without_file_entry_uses_boot_val(m_ansible_module, m_pg_cursor):
    m_pg_cursor.fetchall.side_effect = [[dict(SESSION_ATTRS)], []]
    param = PgParam(m_ansible_module, m_pg_cursor, 'work_mem', 140000)

    assert param.init_value.normalized == 4096 * 1024
    assert param.set('64MB') is True


def test_pg_param_session_value_no_access(m_ansible_module, m_pg_cursor):
    # Without access to pg_file_settings, warn and use the session value
    m_pg_cursor.fetchall.side_effect = [[dict(SESSION_ATTRS)], Exception('permission denied')]
    param = PgParam(m_ansible_module, m_pg_cursor, 'work_mem', 140000)

    assert 'source: user' in m_ansible_module.warn_msg
    assert param.init_value.normalized == 65536 * 1024
    assert param.set('64MB') is False


@pytest.mark.parametrize('source', ['default', 'configuration file', 'command line'])
def test_pg_param_server_value_does_not_read_file_settings(m_ansible_module, m_pg_cursor, source):
    m_pg_cursor.fetchall.return_value = [dict(SESSION_ATTRS, source=source)]
    PgParam(m_ansible_module, m_pg_cursor, 'work_mem', 140000)

    m_pg_cursor.execute.assert_called_once()
    assert m_ansible_module.warn_msg is None


# pg_settings shows archive_command as "(disabled)" while archive_mode is off;
# reset_val holds the value from the configuration files or the command line
ARCHIVE_DISABLED_ATTRS = {
    'setting': '(disabled)', 'reset_val': 'cp %p /arch/%f', 'unit': None, 'context': 'sighup',
    'vartype': 'string', 'boot_val': '', 'pending_restart': False, 'source': 'configuration file',
}


@pytest.mark.parametrize('source', ['configuration file', 'command line'])
def test_pg_param_archive_command_disabled_uses_reset_val(m_ansible_module, m_pg_cursor, source):
    m_pg_cursor.fetchall.return_value = [dict(ARCHIVE_DISABLED_ATTRS, source=source)]
    param = PgParam(m_ansible_module, m_pg_cursor, 'archive_command', 140000)

    m_pg_cursor.execute.assert_called_once()
    assert param.attrs['setting'] == 'cp %p /arch/%f'
    assert 'reset_val' not in param.attrs
    assert param.set('cp %p /arch/%f') is False
    assert param.set('cp %p /other/%f') is True


def test_pg_param_archive_command_disabled_default(m_ansible_module, m_pg_cursor):
    m_pg_cursor.fetchall.return_value = [dict(ARCHIVE_DISABLED_ATTRS, reset_val='', source='default')]
    param = PgParam(m_ansible_module, m_pg_cursor, 'archive_command', 140000)

    assert param.attrs['setting'] == ''
    assert param.init_value.normalized == ''


def test_pg_param_archive_command_enabled_keeps_setting(m_ansible_module, m_pg_cursor):
    m_pg_cursor.fetchall.return_value = [dict(ARCHIVE_DISABLED_ATTRS, setting='cp %p /now/%f')]
    param = PgParam(m_ansible_module, m_pg_cursor, 'archive_command', 140000)

    assert param.attrs['setting'] == 'cp %p /now/%f'


def test_pg_param_disabled_text_of_another_param_is_kept(m_ansible_module, m_pg_cursor):
    m_pg_cursor.fetchall.return_value = [dict(ARCHIVE_DISABLED_ATTRS, reset_val='x')]
    param = PgParam(m_ansible_module, m_pg_cursor, 'restore_command', 140000)

    assert param.attrs['setting'] == '(disabled)'
