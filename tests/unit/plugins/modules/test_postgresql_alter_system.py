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
    FILE_SETTING_QUERY,
    convert_ret_vals,
    normalize_bool_val,
    param_is_guc_list_quote,
    PgParam,
    scan_guc_list,
    split_guc_list,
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


EMPTY_LIST_ERR = ('Due to a PostgreSQL bug in resetting %s '
                  'with ALTER SYSTEM SET, setting it as an empty string '
                  'is not supported by the module to avoid crashes. '
                  'Use `value: _RESET` instead. '
                  'If you think the bug has been fixed, please let us know.')


@pytest.mark.parametrize('param_input,value_input,err_msg', [
    ('work_mem', '1024', None),
    ('log_destination', '', None),
    ('shared_preload_libraries', 'pg_stat_statements', None),
    ('shared_preload_libraries', '', EMPTY_LIST_ERR % 'shared_preload_libraries'),
    ('session_preload_libraries', '', EMPTY_LIST_ERR % 'session_preload_libraries'),
    ('local_preload_libraries', ' ', EMPTY_LIST_ERR % 'local_preload_libraries'),
    ('shared_preload_libraries', '""', EMPTY_LIST_ERR % 'shared_preload_libraries'),
    ('unix_socket_directories', '', EMPTY_LIST_ERR % 'unix_socket_directories'),
    # For the other list params an empty list is valid
    ('search_path', ', ,', None),
    ('search_path', '', None),
    ('search_path', '""', None),
    ('temp_tablespaces', '', None),
    ('output_plugin_libraries', '', None),
    ('oauth_validator_libraries', '', None),
]
)
def test_check_problematic_params(m_ansible_module, param_input, value_input, err_msg):
    check_problematic_params(m_ansible_module, param_input, value_input)
    assert m_ansible_module.err_msg == err_msg


@pytest.mark.parametrize('param_input,value_input', [
    ('search_path', 'a\nb'),
    ('search_path', 'a\rb'),
    ('shared_preload_libraries', 'a,b\nc'),
    ('search_path', '"a, public'),
    ('search_path', '"a"b, public'),
]
)
def test_check_problematic_params_invalid_list(m_ansible_module, param_input, value_input):
    check_problematic_params(m_ansible_module, param_input, value_input)
    assert m_ansible_module.err_msg.startswith('Cannot split the value of %s into list elements: ' % param_input)


@pytest.mark.parametrize('param_input,value_input', [
    ('search_path', '"a\rb"'),
    ('work_mem', 'a\nb'),
]
)
def test_check_problematic_params_line_break_ok(m_ansible_module, param_input, value_input):
    check_problematic_params(m_ansible_module, param_input, value_input)
    assert m_ansible_module.err_msg is None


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
    ('local_preload_libraries', 'value1', ('value1',)),
    ('local_preload_libraries', 'value1,value2,value3', ('value1', 'value2', 'value3')),
    ('local_preload_libraries', '"value1", "value2", "value3"', ('value1', 'value2', 'value3')),
    ('search_path', 'value1', ('value1',)),
    ('search_path', 'value1,value2,value3', ('value1', 'value2', 'value3')),
    ('search_path', '"value1", "value2", "value3"', ('value1', 'value2', 'value3')),
    ('session_preload_libraries', 'value1', ('value1',)),
    ('session_preload_libraries', 'value1,value2,value3', ('value1', 'value2', 'value3')),
    ('session_preload_libraries', '"value1", "value2", "value3"', ('value1', 'value2', 'value3')),
    ('shared_preload_libraries', 'value1', ('value1',)),
    ('shared_preload_libraries', 'value1,value2,value3', ('value1', 'value2', 'value3')),
    ('shared_preload_libraries', '"value1", "value2", "value3"', ('value1', 'value2', 'value3')),
    ('temp_tablespaces', 'value1', ('value1',)),
    ('temp_tablespaces', 'value1,value2,value3', ('value1', 'value2', 'value3')),
    ('temp_tablespaces', '"value1", "value2", "value3"', ('value1', 'value2', 'value3')),
    ('unix_socket_directories', 'value1', ('value1',)),
    ('unix_socket_directories', 'value1,value2,value3', ('value1', 'value2', 'value3')),
    ('unix_socket_directories', '"value1", "value2", "value3"', ('value1', 'value2', 'value3')),
    ('output_plugin_libraries', 'value1,value2,value3', ('value1', 'value2', 'value3')),
    ('output_plugin_libraries', '"value1", "value2", "value3"', ('value1', 'value2', 'value3')),
    # Elements keep their boundaries and the text inside double quotes
    ('search_path', '"a, b", public', ('a, b', 'public')),
    ('search_path', 'a, b, public', ('a', 'b', 'public')),
    ('search_path', '" sales ", public', (' sales ', 'public')),
    # An empty list, as PostgreSQL shows it after ALTER SYSTEM SET search_path = ''
    ('search_path', '""', ()),
    # A value read from postgresql.conf, with a carriage return after the comma
    ('search_path', 'a,\rb', ('a', 'b')),
    ('param', 'value', 'value'),
]
)
def test_value_string(m_ansible_module, param_name, value, expected_normalized):
    obj = ValueString(m_ansible_module, param_name, value, None, 140000)
    assert obj.normalized == expected_normalized


@pytest.mark.parametrize('value,expected', [
    ('', []),
    (',', []),
    (' , ,', []),
    ('a', ['a']),
    ('a,b', ['a', 'b']),
    (' a , b ', ['a', 'b']),
    ('a,,b,', ['a', 'b']),
    ('"$user", public', ['$user', 'public']),
    ('"a,b", c', ['a,b', 'c']),
    ('"we""ird"', ['we"ird']),
    ('" sales ", public', [' sales ', 'public']),
    ('"a, b", public', ['a, b', 'public']),
    ('"", a', ['a']),
    ('"a" , b', ['a', 'b']),
    ('my schema, public', ['my schema', 'public']),
    ('a"b, c', ['a"b', 'c']),
    ('a,\rb', ['a', 'b']),
    ('\t\n a \f\v, b\r\n', ['a', 'b']),
]
)
def test_split_guc_list(value, expected):
    assert split_guc_list(value) == expected


def test_scan_guc_list():
    assert scan_guc_list('"a", b') == [('a', True), ('b', False)]


@pytest.mark.parametrize('value,err_msg', [
    ('"a', 'a double quote is not closed'),
    ('"a"", b', 'a double quote is not closed'),
    ('"a"b, c', 'text follows a closing double quote'),
    ('"a" "b"', 'text follows a closing double quote'),
]
)
def test_split_guc_list_fail(value, err_msg):
    with pytest.raises(ValueError, match=err_msg):
        split_guc_list(value)


def test_value_string_fail(m_ansible_module):
    ValueString(m_ansible_module, 'search_path', '"a', None, 140000)
    assert m_ansible_module.err_msg.startswith('Cannot split the value of search_path into list elements: '
                                               'a double quote is not closed')


@pytest.mark.parametrize('current,desired,changed', [
    ('a, b, public', '"a, b", public', True),
    ('"a, b", public', '"a, b", public', False),
    ('" sales ", public', '" sales ", public', False),
    ('" sales ", public', 'sales, public', True),
    ('"$user", public', '$user,public', False),
    ('""', '', False),
]
)
def test_value_string_list_compare(m_ansible_module, current, desired, changed):
    current_value = ValueString(m_ansible_module, 'search_path', current, None, 140000)
    desired_value = ValueString(m_ansible_module, 'search_path', desired, None, 140000)
    assert (current_value.normalized != desired_value.normalized) is changed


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


@pytest.mark.parametrize('name,value,sql_name,sql_value,pg_ver', [
    ('work_mem', '8192', '"work_mem"', "'8192'", 140000),
    ('UPPERCASE', 'on', '"UPPERCASE"', "'on'", 140000),
    ('TimeZone', 'Europe/Paris', '"TimeZone"', "'Europe/Paris'", 140000),
    ('shared_preload_libraries', 'pg_stat_statements, pgcrypto',
     '"shared_preload_libraries"', "'pg_stat_statements','pgcrypto'", 140000),
    ('pg_stat_statements.track', 'all', '"pg_stat_statements"."track"', "'all'", 140000),
    ('online_analyze.verbose', 'on', '"online_analyze"."verbose"', "'on'", 140000),
    # Only GUC_LIST_QUOTE parameters are split into one literal per element
    ('online_analyze.something', 'a, b', '"online_analyze"."something"', "'a, b'", 140000),
    ('log_destination', 'stderr,csvlog', '"log_destination"', "'stderr,csvlog'", 140000),
    ('TimeZone', 'EST5EDT,M3.2.0,M11.1.0', '"TimeZone"', "'EST5EDT,M3.2.0,M11.1.0'", 140000),
    ('primary_conninfo', 'host=a,b port=5432', '"primary_conninfo"', "'host=a,b port=5432'", 140000),
    ('ssl_ciphers', 'ECDHE-RSA-AES128-GCM-SHA256, ECDHE-RSA-AES256-GCM-SHA384', '"ssl_ciphers"',
     "'ECDHE-RSA-AES128-GCM-SHA256, ECDHE-RSA-AES256-GCM-SHA384'", 140000),
    ('search_path', '"$user", public', '"search_path"', "'$user','public'", 140000),
    ('search_path', 'public,', '"search_path"', "'public'", 140000),
    ('search_path', '"a,b", c', '"search_path"', "'a,b','c'", 140000),
    ('search_path', '" sales ", public', '"search_path"', "' sales ','public'", 140000),
    ('search_path', "o'brien", '"search_path"', "'o''brien'", 140000),
    # Quotes and backslashes are escaped
    ('archive_command', "cp %p '/arch/%f'", '"archive_command"', "'cp %p ''/arch/%f'''", 140000),
    ('archive_command', 'copy %p C:\\arch\\%f', '"archive_command"', "E'copy %p C:\\\\arch\\\\%f'", 140000),
    ('Custom.SUBSYSTEM.option', 'on', '"Custom"."SUBSYSTEM"."option"', "'on'", 140000),
    ('online_analyze.verbose', 'on', '"online_analyze"."verbose"', 'on', 130000),
])
@pytest.mark.parametrize('check_mode', [False, True])
def test_pg_param_set(m_ansible_module, m_pg_cursor, name, value, sql_name, sql_value, pg_ver, check_mode):
    m_ansible_module.check_mode = check_mode
    param = PgParam(m_ansible_module, m_pg_cursor, name, pg_ver)
    # Metadata receives the logical name, without SQL quoting.
    assert m_pg_cursor.execute.call_args[0][1] == (name,)
    m_pg_cursor.reset_mock()

    assert param.set(value) is True
    queries = ['ALTER SYSTEM SET %s = %s' % (sql_name, sql_value), 'SELECT pg_reload_conf()']
    assert postgresql_alter_system.executed_queries == queries
    # The value set in the configuration files is read first (see test_pg_param_set_configured_value)
    executed = [call.args[0] for call in m_pg_cursor.execute.call_args_list]
    assert executed[0] == FILE_SETTING_QUERY
    assert executed[1:] == ([] if check_mode else queries)


@pytest.mark.parametrize('name,sql_name', [
    ('work_mem', '"work_mem"'),
    ('UPPERCASE', '"UPPERCASE"'),
    ('TimeZone', '"TimeZone"'),
    ('online_analyze.verbose', '"online_analyze"."verbose"'),
    ('Custom.SUBSYSTEM.option', '"Custom"."SUBSYSTEM"."option"'),
])
@pytest.mark.parametrize('check_mode', [False, True])
def test_pg_param_reset(m_ansible_module, m_pg_cursor, name, sql_name, check_mode):
    m_ansible_module.check_mode = check_mode
    param = PgParam(m_ansible_module, m_pg_cursor, name, 140000)
    assert m_pg_cursor.execute.call_args[0][1] == (name,)
    m_pg_cursor.reset_mock()

    assert param.reset() is True
    queries = ['ALTER SYSTEM RESET %s' % sql_name, 'SELECT pg_reload_conf()']
    assert postgresql_alter_system.executed_queries == queries
    assert [call.args[0] for call in m_pg_cursor.execute.call_args_list] == ([] if check_mode else queries)


PENDING_ATTRS = {
    'setting': '', 'reset_val': '', 'unit': None, 'context': 'postmaster', 'vartype': 'string',
    'pending_restart': True, 'source': 'default',
}


def test_pg_param_set_pending_restart_idempotent(m_ansible_module, m_pg_cursor):
    # pg_settings shows the running value, pg_file_settings the pending one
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
    # Without access to pg_file_settings, fall back to the running value
    m_pg_cursor.fetchall.side_effect = [[dict(PENDING_ATTRS)], Exception('permission denied')]
    param = PgParam(m_ansible_module, m_pg_cursor, 'shared_preload_libraries', 140000)

    assert param.init_value.normalized == ()
    assert param.set('pg_stat_statements') is True


@pytest.mark.parametrize('check_mode', [False, True])
def test_pg_param_set_idempotent(m_ansible_module, m_pg_cursor, check_mode):
    m_ansible_module.check_mode = check_mode
    m_pg_cursor.fetchall.return_value[0]['vartype'] = 'bool'
    param = PgParam(m_ansible_module, m_pg_cursor, 'online_analyze.verbose', 140000)
    m_pg_cursor.reset_mock()

    assert param.set('False') is False
    assert postgresql_alter_system.executed_queries == []
    m_pg_cursor.execute.assert_not_called()


@pytest.mark.parametrize('name', [
    'work mem',
    'work%mem',
    'custom..option',
    'custom.subsystem.option',
    '"online_analyze.verbose',
])
def test_pg_param_unknown_name_fails_before_alter_system(mocker, m_pg_cursor, name):
    module = mocker.MagicMock()
    module.fail_json.side_effect = ValueError
    # Even syntactically valid names must be registered in pg_settings.
    m_pg_cursor.fetchall.return_value = []

    with pytest.raises(ValueError):
        PgParam(module, m_pg_cursor, name, 140000)

    module.fail_json.assert_called_once_with(msg='Parameter %s does not exist' % name)
    m_pg_cursor.execute.assert_called_once_with(
        'SELECT setting, reset_val, unit, context, vartype, enumvals, '
        'boot_val, min_val, max_val, pending_restart, source '
        'FROM pg_catalog.pg_settings where name = %s', (name,))
    assert postgresql_alter_system.executed_queries == []


@pytest.mark.parametrize('name,logical_name,sql_name', [
    ('online_analyze.verbose', 'online_analyze.verbose', '"online_analyze"."verbose"'),
    ('"online_analyze.verbose"', 'online_analyze.verbose', '"online_analyze"."verbose"'),
    ('"Select.From.MixedCase"', 'Select.From.MixedCase', '"Select"."From"."MixedCase"'),
])
@pytest.mark.parametrize('value', ['on', '_RESET'])
@pytest.mark.parametrize('check_mode', [False, True])
def test_main_quoted_and_unquoted_names(mocker, m_pg_cursor, name, logical_name, sql_name, value, check_mode):
    module = mocker.MagicMock()
    module.params = dict(param=name, value=value, session_role=None, trust_input=False)
    module.check_mode = check_mode
    mocker.patch.object(postgresql_alter_system, 'AnsibleModule', return_value=module)
    mocker.patch.object(postgresql_alter_system, 'ensure_required_libs')
    mocker.patch.object(postgresql_alter_system, 'get_conn_params', return_value={})
    mocker.patch.object(postgresql_alter_system, 'pg_cursor_args', {})
    connection = mocker.MagicMock()
    connection.cursor.return_value = m_pg_cursor
    mocker.patch.object(postgresql_alter_system, 'connect_to_db', return_value=(connection, None))
    mocker.patch.object(postgresql_alter_system, 'get_server_version', return_value=140000)
    check_input = mocker.spy(postgresql_alter_system, 'check_input')
    m_pg_cursor.fetchall.return_value = [dict(
        setting='off', reset_val='off', unit=None, context='user', vartype='bool', enumvals=None,
        boot_val='off', min_val=None, max_val=None, pending_restart=False, source='default',
    )]

    postgresql_alter_system.main()

    metadata_calls = [call for call in m_pg_cursor.execute.call_args_list
                      if call.args[0].startswith('SELECT setting')]
    # pg_settings before and after; pg_file_settings when setting a value
    assert len(metadata_calls) == (2 if value == '_RESET' else 3)
    assert all(call.args[1] == (logical_name,) for call in metadata_calls)
    query = ('ALTER SYSTEM RESET %s' % sql_name if value == '_RESET'
             else "ALTER SYSTEM SET %s = 'on'" % sql_name)
    queries = [query, 'SELECT pg_reload_conf()']
    assert postgresql_alter_system.executed_queries == queries
    assert [call.args[0] for call in m_pg_cursor.execute.call_args_list
            if call not in metadata_calls] == ([] if check_mode else queries)
    check_input.assert_called_once_with(module, name, value, None)
    module.exit_json.assert_called_once()
    assert module.exit_json.call_args.kwargs['changed'] is True


@pytest.mark.parametrize('name', [
    'shared_preload_libraries', '"shared_preload_libraries"', 'session_preload_libraries', 'unix_socket_directories',
])
def test_main_quoted_name_cannot_bypass_problematic_param_check(mocker, name):
    module = mocker.MagicMock()
    module.params = dict(param=name, value='', session_role=None, trust_input=True)
    module.fail_json.side_effect = ValueError
    mocker.patch.object(postgresql_alter_system, 'AnsibleModule', return_value=module)
    ensure_libs = mocker.patch.object(postgresql_alter_system, 'ensure_required_libs', side_effect=AssertionError)

    with pytest.raises(ValueError):
        postgresql_alter_system.main()

    module.fail_json.assert_called_once()
    assert 'Use `value: _RESET` instead.' in module.fail_json.call_args.kwargs['msg']
    ensure_libs.assert_not_called()


@pytest.mark.parametrize('param,value,current,changed', [
    ('search_path', '', '"$user", public', True),
    ('search_path', '""', '"$user", public', True),
    ('temp_tablespaces', ', ,', 'ts1', True),
    # PostgreSQL stores an empty list as '""'
    ('search_path', '', '""', False),
    ('temp_tablespaces', '""', '""', False),
])
def test_main_empty_list(mocker, m_pg_cursor, param, value, current, changed):
    module = mocker.MagicMock()
    module.params = dict(param=param, value=value, session_role=None, trust_input=True)
    module.check_mode = True
    mocker.patch.object(postgresql_alter_system, 'AnsibleModule', return_value=module)
    mocker.patch.object(postgresql_alter_system, 'ensure_required_libs')
    mocker.patch.object(postgresql_alter_system, 'get_conn_params', return_value={})
    mocker.patch.object(postgresql_alter_system, 'pg_cursor_args', {})
    connection = mocker.MagicMock()
    connection.cursor.return_value = m_pg_cursor
    mocker.patch.object(postgresql_alter_system, 'connect_to_db', return_value=(connection, None))
    mocker.patch.object(postgresql_alter_system, 'get_server_version', return_value=180000)
    m_pg_cursor.fetchall.return_value = [dict(
        setting=current, reset_val=current, unit=None, context='user', vartype='string', enumvals=None,
        boot_val='', min_val=None, max_val=None, pending_restart=False, source='configuration file',
    )]

    postgresql_alter_system.main()

    module.fail_json.assert_not_called()
    assert module.exit_json.call_args.kwargs['changed'] is changed
    queries = ['ALTER SYSTEM SET "%s" = \'\'' % param, 'SELECT pg_reload_conf()'] if changed else []
    assert postgresql_alter_system.executed_queries == queries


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


def test_file_setting_query_ignores_name_case():
    # pg_file_settings holds names as written in the file, e.g. "datestyle"
    assert 'pg_catalog.lower(name) = pg_catalog.lower(%s)' in FILE_SETTING_QUERY


@pytest.mark.parametrize('source', ['client', 'session'])
def test_pg_param_session_value_mixed_case_name(m_ansible_module, m_pg_cursor, source):
    # psycopg 3 connections run SET datestyle, so DateStyle has the session source
    m_pg_cursor.fetchall.side_effect = [
        [dict(setting='ISO, MDY', reset_val='ISO, MDY', unit=None, context='user', vartype='string',
              boot_val='ISO, MDY', pending_restart=False, source=source)],
        [{'setting': 'ISO, DMY'}],
    ]
    param = PgParam(m_ansible_module, m_pg_cursor, 'DateStyle', 140000)

    assert m_pg_cursor.execute.call_args[0] == (FILE_SETTING_QUERY, ('DateStyle',))
    assert param.init_value.normalized == 'ISO, DMY'
    assert param.set('ISO, DMY') is False


def configured_attrs(setting, vartype, unit=None, boot_val=None, enumvals=None, context='sighup'):
    return dict(setting=setting, reset_val=setting, unit=unit, context=context, vartype=vartype,
                enumvals=enumvals, boot_val=boot_val, pending_restart=False, source='configuration file')


# pg_settings shows another form of the value set in the configuration files
@pytest.mark.parametrize('name,attrs,configured,value', [
    ('synchronous_commit', configured_attrs('on', 'enum', boot_val='on'), 'true', 'true'),
    ('synchronous_commit', configured_attrs('off', 'enum', boot_val='on'), 'NO', 'no'),
    ('archive_mode', configured_attrs('on', 'enum', boot_val='off', context='postmaster'), '1', '1'),
    ('client_min_messages', configured_attrs('debug2', 'enum', boot_val='notice'), 'debug', 'debug'),
    ('wal_level', configured_attrs('replica', 'enum', boot_val='replica', context='postmaster'), 'hot_standby', 'hot_standby'),
    ('wal_compression', configured_attrs('zstd', 'enum', boot_val='off'), 'on', 'on'),
    ('timing_clock_source', configured_attrs('auto (tsc)', 'enum', boot_val='auto'), 'auto', 'auto'),
    ('DateStyle', configured_attrs('ISO, DMY', 'string', boot_val='ISO, MDY'), 'iso, dmy', 'iso, dmy'),
    ('TimeZone', configured_attrs('Europe/Rome', 'string', boot_val='GMT'), 'europe/rome', 'europe/rome'),
    ('TimeZone', configured_attrs('<+01>-01', 'string', boot_val='GMT'), '+1', '+1'),
    ('cluster_name', configured_attrs('caf\\xc3\\xa9', 'string', boot_val='', context='postmaster'), 'caf\u00e9', 'caf\u00e9'),
    ('autovacuum_work_mem', configured_attrs('64', 'integer', 'kB', boot_val='-1'), '10', '10'),
    ('wal_buffers', configured_attrs('4', 'integer', '8kB', boot_val='-1', context='postmaster'), '2', '2'),
    ('log_file_mode', configured_attrs('0640', 'integer', boot_val='384'), '416', '416'),
    ('vacuum_cost_limit', configured_attrs('8', 'integer', boot_val='200'), '010', '010'),
])
def test_pg_param_set_configured_value(m_ansible_module, m_pg_cursor, name, attrs, configured, value):
    m_ansible_module.check_mode = False
    m_pg_cursor.fetchall.side_effect = [[attrs], [{'setting': configured, 'error': None}]]
    param = PgParam(m_ansible_module, m_pg_cursor, name, 190000)
    m_pg_cursor.reset_mock()

    assert param.set(value) is False
    # The files can hold a value the server has not loaded yet, unless the parameter needs a restart
    queries = [] if attrs['context'] == 'postmaster' else ['SELECT pg_reload_conf()']
    assert postgresql_alter_system.executed_queries == queries
    assert [call.args[0] for call in m_pg_cursor.execute.call_args_list] == [FILE_SETTING_QUERY] + queries


def test_pg_param_set_configured_value_check_mode(m_ansible_module, m_pg_cursor):
    m_ansible_module.check_mode = True
    m_pg_cursor.fetchall.side_effect = [[configured_attrs('on', 'enum', boot_val='on')],
                                        [{'setting': 'true', 'error': None}]]
    param = PgParam(m_ansible_module, m_pg_cursor, 'synchronous_commit', 190000)
    m_pg_cursor.reset_mock()

    assert param.set('true') is False
    m_pg_cursor.execute.assert_called_once_with(FILE_SETTING_QUERY, ('synchronous_commit',))


# The entry has an error when PostgreSQL rejects the value, or when a parameter
# that needs a restart runs with another value
@pytest.mark.parametrize('name,attrs,value', [
    ('synchronous_commit', configured_attrs('on', 'enum', boot_val='on'), 't'),
    ('max_connections', configured_attrs('100', 'integer', boot_val='100', context='postmaster'), '150'),
    ('transaction_buffers', configured_attrs('64', 'integer', '8kB', boot_val='0', context='postmaster'), '0'),
    ('transaction_buffers', dict(configured_attrs('32', 'integer', '8kB', boot_val='0', context='postmaster'),
                                 source='override'), '64'),
])
def test_pg_param_set_configured_value_not_applied(m_ansible_module, m_pg_cursor, name, attrs, value):
    m_ansible_module.check_mode = True
    m_pg_cursor.fetchall.side_effect = [[attrs], [{'setting': value, 'error': 'setting could not be applied'}]]
    param = PgParam(m_ansible_module, m_pg_cursor, name, 190000)

    assert param.set(value) is True
    assert postgresql_alter_system.executed_queries == [
        "ALTER SYSTEM SET \"%s\" = '%s'" % (name, value), 'SELECT pg_reload_conf()']


# pg_settings shows the value of the socket, e.g. 0 on a Unix-domain socket
@pytest.mark.parametrize('name', ['tcp_keepalives_idle', 'tcp_keepalives_interval',
                                  'tcp_keepalives_count', 'tcp_user_timeout'])
@pytest.mark.parametrize('server,value,changed', [
    ('60', '60', False),
    ('60', '0', True),
    ('0', '60', True),
    ('0', '0', False),
])
def test_pg_param_connection_value_compares_with_reset_val(m_ansible_module, m_pg_cursor, name, server, value, changed):
    m_ansible_module.check_mode = True
    m_pg_cursor.fetchall.side_effect = [
        [dict(configured_attrs('0', 'integer', boot_val='0'), reset_val=server)],
        [{'setting': server, 'error': None}],
    ]
    param = PgParam(m_ansible_module, m_pg_cursor, name, 190000)

    assert param.attrs['setting'] == server
    assert param.set(value) is changed


# A value PostgreSQL computes is shown instead of the one set; without a file entry,
# the default value applies. With an entry, PostgreSQL reports an error for it
# although the server uses it, because it differs from the computed value
@pytest.mark.parametrize('with_entry', [False, True])
@pytest.mark.parametrize('name,attrs,value', [
    ('wal_buffers', configured_attrs('512', 'integer', '8kB', boot_val='-1', context='postmaster'), '-1'),
    ('transaction_buffers', configured_attrs('32', 'integer', '8kB', boot_val='0', context='postmaster'), '0'),
    ('io_max_concurrency', configured_attrs('64', 'integer', boot_val='-1', context='postmaster'), '-1'),
])
def test_pg_param_set_computed_default(m_ansible_module, m_pg_cursor, name, attrs, value, with_entry):
    entries = [{'setting': value, 'error': 'setting could not be applied'}] if with_entry else []
    m_pg_cursor.fetchall.side_effect = [[dict(attrs, source='override')], entries]
    param = PgParam(m_ansible_module, m_pg_cursor, name, 190000)

    assert param.set(value) is False
    assert postgresql_alter_system.executed_queries == []


@pytest.mark.parametrize('configured,value', [
    ('true', 'off'),
    ('true', 'local'),
    ('on', 'true'),
])
def test_pg_param_set_configured_value_changed(m_ansible_module, m_pg_cursor, configured, value):
    m_pg_cursor.fetchall.side_effect = [[configured_attrs('on', 'enum', boot_val='on')], [{'setting': configured, 'error': None}]]
    param = PgParam(m_ansible_module, m_pg_cursor, 'synchronous_commit', 190000)

    assert param.set(value) is True
    assert postgresql_alter_system.executed_queries[0] == "ALTER SYSTEM SET \"synchronous_commit\" = '%s'" % value


def test_pg_param_set_configured_value_no_access(m_ansible_module, m_pg_cursor):
    # Without access to pg_file_settings, the value pg_settings shows is used, without a warning
    m_ansible_module.check_mode = True
    m_pg_cursor.fetchall.side_effect = [[configured_attrs('on', 'enum', boot_val='on')], Exception('permission denied')]
    param = PgParam(m_ansible_module, m_pg_cursor, 'synchronous_commit', 190000)

    assert param.set('true') is True
    assert m_ansible_module.warn_msg is None
    assert m_ansible_module.err_msg is None


def test_pg_param_set_configured_value_unreadable(m_ansible_module, m_pg_cursor):
    # A value written by hand that the module cannot read does not match and does not fail
    m_ansible_module.check_mode = True
    m_pg_cursor.fetchall.side_effect = [[configured_attrs('16', 'integer', boot_val='200')], [{'setting': '0x10', 'error': None}]]
    param = PgParam(m_ansible_module, m_pg_cursor, 'vacuum_cost_limit', 190000)

    assert param.set('20') is True
    assert m_ansible_module.err_msg is None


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
