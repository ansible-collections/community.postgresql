#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) Andrei Klychkov (@Andersson007) <andrew.a.klychkov@gmail.com>
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r'''
---
module: postgresql_alter_system
short_description: Change a PostgreSQL server configuration parameter
description:
  - Supports C(PostgreSQL 14) or later.
  - Allows to change a PostgreSQL server configuration parameter.
  - The module uses ALTER SYSTEM command and applies changes by reload server configuration.
  - Some parameters require PostgreSQL to restart. See the RV(restart_required) return value.

version_added: '3.13.0'

options:
  param:
    description:
    - Name of PostgreSQL server parameter.
    - Accepts a logical name such as C(online_analyze.verbose), optionally enclosed in SQL double quotes.
    - Dotted names are treated as one configuration parameter name.
    type: str
    required: true

  value:
    description:
    - Parameter value to set.
    - Specify the value in appropriate units!
    - For memory-related parameters of type integer, it is C(B), C(kB), C(MB), C(GB), and C(TB).
    - For time-related parameters, it is C(us), C(ms), C(s), C(min), C(h), and C(d).
    - Fractional values such as V(1.5MB) are accepted. PostgreSQL rounds a value given with a unit
      to a multiple of the next smaller unit, for example V(1.0001GB) to V(1024MB), then rounds the
      value of an integer parameter to a whole number of the unit shown in C(pg_catalog.pg_settings).
      The module compares values the same way.
    - Use V(_RESET) to run the C(ALTER SYSTEM RESET param) which will remove
      a corresponding entry from C(postgresql.auto.conf). Always returns C(changed=True).
    - For boolean parameters, pass the V("on") or V("off") string.
    - An empty value is not supported for C(shared_preload_libraries), C(session_preload_libraries),
      C(local_preload_libraries) and C(unix_socket_directories). PostgreSQL stores it as one element
      with an empty name, so it fails to start or to accept new connections. Use V(_RESET) instead.
      Other list parameters, such as C(search_path) or C(temp_tablespaces), accept an empty value.
    - For list parameters with the GUC_LIST_QUOTE flag, separate the elements with commas.
      Enclose an element that contains a comma in double quotes, for example V("a,b", c).
      Text inside double quotes, spaces included, is kept as it is, and two double quotes
      inside it stand for one.
      Any other value is passed to PostgreSQL as one value, even if it contains commas.
    type: str
    required: true

  session_role:
    description:
    - Switch to session_role after connecting. The specified session_role must
      be a role that the current login_user is a member of.
    - Permissions checking for SQL commands is carried out as though
      the O(session_role) were the one that had logged in originally.
    type: str

  login_db:
    description:
    - Name of database to connect.
    type: str

  trust_input:
    description:
    - If V(false), check whether values of parameters are potentially dangerous.
    - It makes sense to use V(false) only when SQL injections are possible.
    type: bool
    default: true

notes:
- For some parameters restart of PostgreSQL server is required.
  See official documentation U(https://www.postgresql.org/docs/current/view-pg-settings.html).

attributes:
  check_mode:
    support: full
  idempotent:
    support: partial
    details:
      - The module is not idempotent when O(value=_RESET) — it always runs C(ALTER SYSTEM RESET)
        and reports changed=true.
      - For all other values, the module compares the desired value against the current
        setting in C(pg_catalog.pg_settings) and reports changed=false when they match.
      - When the parameter waits for a restart (C(pending_restart=true)), the module compares
        the desired value against the last entry in C(pg_catalog.pg_file_settings) instead,
        because C(pg_catalog.pg_settings) still shows the running value.
        If the session cannot read C(pg_catalog.pg_file_settings), the module uses the
        running value and can report changed=true until PostgreSQL is restarted.
      - When the parameter is set for the role or the database the module connects to,
        for all roles, for the connection or for the session, C(pg_catalog.pg_settings) shows that value.
        The module then compares the desired value against the last entry in
        C(pg_catalog.pg_file_settings), or against the default value if there is none.
        If the session cannot read C(pg_catalog.pg_file_settings), the module warns and
        uses the value C(pg_catalog.pg_settings) shows.
      - While C(archive_mode) is off, C(pg_catalog.pg_settings) shows C(archive_command)
        as C((disabled\)). The module then uses the value the server applies, from the
        configuration files or the command line (C(reset_val)), both to compare it with the
        desired value and in the returned C(diff).
      - C(pg_catalog.pg_settings) can show a value in another form than the one set,
        for example C(on) for C(synchronous_commit=true), C(ISO, DMY) for C(DateStyle=iso, dmy),
        C(UTC) for C(TimeZone=utc), or the computed value for C(wal_buffers=-1).
        When the desired value differs from the value C(pg_catalog.pg_settings) shows,
        the module also compares it with the last entry in C(pg_catalog.pg_file_settings),
        or with the default value if there is none, and does not run C(ALTER SYSTEM) when they match.
        It still reloads the server configuration, unless the parameter needs a restart, because
        the files can hold a value the server has not loaded yet, and reports changed=true
        if the reload changes the parameter. In check mode it reports changed=false.
        If the session cannot read C(pg_catalog.pg_file_settings), the module reports changed=true.
      - For C(tcp_keepalives_idle), C(tcp_keepalives_interval), C(tcp_keepalives_count) and
        C(tcp_user_timeout), C(pg_catalog.pg_settings) shows the value of the connection socket,
        for example C(0) on a Unix-domain socket. The module uses the value of the server
        (C(reset_val)), both to compare it with the desired value and in the returned C(diff).

seealso:
- module: community.postgresql.postgresql_info
- name: PostgreSQL server configuration
  description: General information about PostgreSQL server configuration.
  link: https://www.postgresql.org/docs/current/runtime-config.html
- name: PostgreSQL view pg_catalog.pg_settings reference
  description: Complete reference of the pg_catalog.pg_settings view documentation.
  link: https://www.postgresql.org/docs/current/view-pg-settings.html
- name: PostgreSQL ALTER SYSTEM command reference
  description: Complete reference of the ALTER SYSTEM command documentation.
  link: https://www.postgresql.org/docs/current/sql-altersystem.html

author:
- Andrew Klychkov (@Andersson007)
- Daniele Giudice (@RealGreenDragon)

extends_documentation_fragment:
- community.postgresql.postgres
'''

EXAMPLES = r'''
- name: Set work_mem
  community.postgresql.postgresql_alter_system:
    param: work_mem
    value: 1024

- name: Reset work_mem
  community.postgresql.postgresql_alter_system:
    param: work_mem
    value: _RESET

- name: Set TimeZone parameter (careful, case sensitive)
  community.postgresql.postgresql_alter_system:
    param: TimeZone
    value: 'Europe/Paris'
'''

RETURN = r'''
attrs:
  description:
  - Parameter attributes from C(pg_catalog.pg_settings)
    that do not change.
  returned: success
  type: dict
  sample: {
    'unit': 'kB',
    'context': 'user',
    'vartype': 'integer',
    'enumvals': null,
    'min_val': 64,
    'max_val': 2147483647,
    'boot_val': 4096,
  }
diff:
  description:
  - A dictionary the C(before) and C(after) keys.
  - Each key contains a dictionary of key-value pairs
    representing changeable columns and values for the parameter
    obtained from the pg_catalog.pg_settings relation.
  returned: success
  type: dict
  sample: {
    'before': {
        'setting': 4096,
        'pending_restart': false
    },
    'after': {
        'setting': 8192,
        'pending_restart': false,
    }
  }

executed_queries:
  description:
  - List of executed queries that change the configuration,
    followed by C(SELECT pg_reload_conf()) that applies it.
  - Queries that only read parameter information are not included.
  - In the check mode, returns the queries that
    would be supposed to get executed in the real mode.
  returned: success
  type: list
  elements: str
  sample: ["ALTER SYSTEM SET \"work_mem\" = '8MB'", "SELECT pg_reload_conf()"]

restart_required:
  description:
  - Indicates if restart of PostgreSQL is required or not.
  - Added here for convenience. Can be also determined from
    the diff["after"]["pending_restart"] return value.
  returned: success
  type: bool
  sample: true
'''


from ansible.module_utils.basic import AnsibleModule
from ansible.module_utils.common.text.converters import to_native
from ansible_collections.community.postgresql.plugins.module_utils.database import \
    check_input, pg_quote_literal, pg_quote_name, pg_unquote_name
from ansible_collections.community.postgresql.plugins.module_utils.postgres import (
    connect_to_db,
    ensure_required_libs,
    get_conn_params,
    get_server_version,
    pg_cursor_args,
    postgres_common_argument_spec,
)

executed_queries = []

PG_SUPPORTED_VER = 140000

# GUC_LIST_QUOTE parameters list for each version where they changed (from PG_REQ_VER).
# It is a tuple of tuples as we need to iterate it in order.
# Reference: variable_is_guc_list_quote() in PostgreSQL src/bin/pg_dump/dumputils.c.
# output_plugin_libraries exists since minor releases 14.24, 15.19, 16.15, 17.11
# and 18.6: listing it for the whole major version is harmless, as the module
# fails earlier for a parameter the server does not have.
PARAMETERS_GUC_LIST_QUOTE = (
    (180000, (
        'local_preload_libraries',
        'oauth_validator_libraries',
        'output_plugin_libraries',
        'search_path',
        'session_preload_libraries',
        'shared_preload_libraries',
        'temp_tablespaces',
        'unix_socket_directories'
    )),
    (140000, (
        'local_preload_libraries',
        'output_plugin_libraries',
        'search_path',
        'session_preload_libraries',
        'shared_preload_libraries',
        'temp_tablespaces',
        'unix_socket_directories'
    )),
    (90400, (
        'local_preload_libraries',
        'search_path',
        'session_preload_libraries',
        'shared_preload_libraries',
        'temp_tablespaces'
    )),
)


def param_is_guc_list_quote(server_version, name):
    for guc_list_quote_ver, guc_list_quote_params in PARAMETERS_GUC_LIST_QUOTE:
        if server_version >= guc_list_quote_ver:
            return name in guc_list_quote_params
    return False


# Whitespace characters of the PostgreSQL SQL scanner (scanner_isspace()).
# PostgreSQL 16 does not count the vertical tab; it is accepted here for all versions.
GUC_LIST_SPACES = ' \t\n\r\f\v'


def scan_guc_list(value):
    """Split the value of a GUC_LIST_QUOTE parameter into (element, quoted) pairs.

    Follows SplitGUCList() in PostgreSQL src/backend/utils/adt/varlena.c:
    elements are separated by commas and whitespace around them is dropped.
    An element enclosed in double quotes is taken literally, including commas
    and whitespace, and two double quotes inside it stand for one.
    Unlike PostgreSQL, an element without double quotes ends at the next comma,
    so it can contain whitespace, and empty elements are dropped:
    '', '""' and ', ,' all give an empty list.

    Raises ValueError for a double quote that is not closed
    or for text between a closing double quote and the next comma.
    """
    pairs = []
    pos = 0
    length = len(value)
    while True:
        while pos < length and value[pos] in GUC_LIST_SPACES:
            pos += 1

        if pos < length and value[pos] == '"':
            parts = []
            pos += 1
            while True:
                end = value.find('"', pos)
                if end == -1:
                    raise ValueError("a double quote is not closed")
                parts.append(value[pos:end])
                pos = end + 1
                if value[pos:pos + 1] != '"':
                    break
                parts.append('"')
                pos += 1
            element = ''.join(parts)
            quoted = True
            while pos < length and value[pos] in GUC_LIST_SPACES:
                pos += 1
            if pos < length and value[pos] != ',':
                raise ValueError("text follows a closing double quote")
        else:
            end = value.find(',', pos)
            if end == -1:
                end = length
            element = value[pos:end].strip(GUC_LIST_SPACES)
            quoted = False
            pos = end

        if element:
            pairs.append((element, quoted))
        if pos >= length:
            return pairs
        # Skip the comma
        pos += 1


def split_guc_list(value):
    """Return the elements of a GUC_LIST_QUOTE parameter value (see scan_guc_list)."""
    return [element for element, dummy in scan_guc_list(value)]


def check_pg_version(module, pg_ver):
    if pg_ver < PG_SUPPORTED_VER:
        msg = ("PostgreSQL version %s is supported, but %s is used. "
               "Before filing a bug report, please run your task "
               "on a supported version of PostgreSQL." % (PG_SUPPORTED_VER, pg_ver))
        module.warn(msg)


# ALTER SYSTEM SET stores an empty string for a GUC_LIST_QUOTE parameter as '""',
# i.e. a list with one element whose name is empty. For these parameters PostgreSQL
# then fails to start (shared_preload_libraries, unix_socket_directories) or to
# accept new connections (session_preload_libraries, local_preload_libraries).
# For the other GUC_LIST_QUOTE parameters the empty name matches nothing,
# so '""' works as an empty list, e.g. search_path = '' for secure schema usage.
PARAMETERS_EMPTY_LIST_UNSAFE = (
    'local_preload_libraries',
    'session_preload_libraries',
    'shared_preload_libraries',
    'unix_socket_directories',
)


def check_problematic_params(module, param, value):
    # The check runs before connecting, so it covers the parameters of all versions.
    is_guc_list_quote = any(param in params for dummy, params in PARAMETERS_GUC_LIST_QUOTE)
    if not is_guc_list_quote:
        return

    # ALTER SYSTEM rejects a line feed in any value. A carriage return or
    # a line feed inside an element without double quotes, e.g. 'a\nb',
    # most likely separates two elements, so the value is rejected
    # instead of being stored as one element.
    try:
        pairs = scan_guc_list(value)
        if any(not quoted and ('\n' in elem or '\r' in elem) for elem, quoted in pairs):
            raise ValueError("an element without double quotes contains a line break; "
                             "separate the elements with commas or enclose "
                             "the element in double quotes")
        is_empty = not pairs
    except ValueError as e:
        module.fail_json(msg="Cannot split the value of %s into list elements: %s." % (param, to_native(e)))
    else:
        if is_empty and param in PARAMETERS_EMPTY_LIST_UNSAFE:
            msg = ("Due to a PostgreSQL bug in resetting %s "
                   "with ALTER SYSTEM SET, setting it as an empty string "
                   "is not supported by the module to avoid crashes. "
                   "Use `value: _RESET` instead. "
                   "If you think the bug has been fixed, please let us know." % param)
            module.fail_json(msg=msg)

# Andersson007 originally used ABC, but it turned out that
# Python 2.7 does not support it. As of 2025-03-27 it's still
# supported by Ansible on target hosts until ~mid May, 2025,
# so we, as a certified collection must support it as well.
# TODO revisit this after May, 2025 to uncomment and use
# as a parent class in all the Value* classes.
# class Value(ABC):
    # This abstract class is a blueprint for "real" classes
    # that represent values of certain types.
    # This makes practical sense as we want the classes
    # have same set of parameters to instantiate them
    # in the same manner.
    # If you need to handle parameters of a new type
    # or if you need to handle some combination of vartype
    # and unit differently (like we do it with ValueMem or ValueTime),
    # create another class using this class as parent.

    # To understand why we use this, take a look at how
    # the child classes are instantiated in a similar manner
#    @abstractmethod
#    def __init__(self, module, param_name, value, default_unit, pg_ver):
#        pass


class ValueBool():
    """Represents a parameter of type bool."""
    # SELECT * FROM pg_catalog.pg_settings WHERE vartype = 'bool'

    def __init__(self, module, param_name, value, default_unit, pg_ver=None):
        # We do not use all the parameters in every class
        # like default_unit, etc., but we need them to instantiate
        # classes in a standard manner
        self.normalized = self.__normalize(value)

    def __normalize(self, value):
        return normalize_bool_val(value)


class ValueInt():
    """Represents a parameter of type integer.
    Memory- and time-related parameters are handled by dedicated classes.
    """
    # SELECT * FROM pg_catalog.pg_settings WHERE vartype = 'integer' and unit IS NULL

    def __init__(self, module, param_name, value, default_unit, pg_ver=None):
        # We do not use all the parameters in every class
        # like default_unit, etc., but we need them to instantiate
        # classes in a standard manner
        self.normalized = to_int(module, value)


class ValueString():
    """Represents a parameter of type string."""
    # SELECT * FROM pg_catalog.pg_settings WHERE vartype = 'string'

    def __init__(self, module, param_name, value, default_unit, pg_ver):
        # We do not use all the parameters in every class
        # like default_unit, etc., but we need them to instantiate
        # classes in a standard manner.

        # It typically doesn't need normalization,
        # so accept it as is
        self.normalized = self.__normalize(module, pg_ver, param_name, value)

    def __normalize(self, module, pg_ver, param_name, value):
        # A list parameter is compared element by element, as PostgreSQL reads it:
        # '"a, b", c' has two elements and 'a, b, c' has three.
        if param_is_guc_list_quote(pg_ver, param_name):
            try:
                return tuple(split_guc_list(value))
            except ValueError as e:
                module.fail_json(msg="Cannot split the value of %s into list elements: %s. "
                                     "Value: %r" % (param_name, to_native(e), value))

        return value


class ValueEnum():
    """Represents a parameter of type enum."""
    # SELECT * FROM pg_catalog.pg_settings WHERE vartype = 'enum'

    def __init__(self, module, param_name, value, default_unit, pg_ver=None):
        # We do not use all the parameters in every class
        # like default_unit, etc., but we need them to instantiate
        # classes in a standard manner.

        # It typically doesn't need normalization,
        # so accept it as is
        self.normalized = self.__normalize(value)

    def __normalize(self, value):
        # YAML booleans such as on/off reach the module as "True" and "False",
        # as the value option is a string
        if value in ("True", "False"):
            return normalize_bool_val(value)
        # PostgreSQL matches enum values case-insensitively and
        # pg_catalog.pg_settings shows them in lower case. Boolean prefixes
        # such as "t" are not valid enum values: ALTER SYSTEM rejects them
        return value.lower()


def normalize_bool_val(value):
    """Return "on" or "off" for any boolean spelling PostgreSQL accepts.

    PostgreSQL accepts, case-insensitively, true, false, yes, no, on, off, 1, 0
    and unique prefixes of them, e.g. "t" or "of", without surrounding spaces.
    pg_catalog.pg_settings shows booleans as "on" and "off". YAML booleans such
    as on/off reach the module as "True" and "False", as the value option is
    a string. Any other value is returned unchanged, so ALTER SYSTEM rejects it.
    """
    lowered = value.lower()
    if not lowered:
        return value
    if 'true'.startswith(lowered) or 'yes'.startswith(lowered) or lowered in ('on', '1'):
        return "on"
    if 'false'.startswith(lowered) or 'no'.startswith(lowered) or lowered in ('of', 'off', '0'):
        return "off"
    return value


class ValueReal():
    """Represents a parameter of type real."""
    # SELECT * FROM pg_catalog.pg_settings WHERE vartype = 'real'

    def __init__(self, module, param_name, value, default_unit, pg_ver=None):
        # We do not use all the parameters in every class
        # like default_unit, etc., but we need them to instantiate
        # classes in a standard manner
        self.module = module
        self.normalized = self.__normalize(value)

    def __normalize(self, value):
        # Drop the unit part as there's only "ms" or nothing
        if len(value) > 2 and value[-2:].isalpha():
            value = value[:-2]

        # pg_settings shows real values with 6 significant digits (C format %g),
        # e.g. 1e-05 for 0.00001, so compare them with the same precision
        return float('%g' % to_float(self.module, value))


class ValueTime():
    """Represents a time-related parameter.

    The normalized value is in microseconds, rounded as PostgreSQL stores it
    in the unit of the parameter (see to_param_unit).
    """

    # From the largest to the smallest unit, as in the conversion table of PostgreSQL
    UNITS = ("d", "h", "min", "s", "ms", "us")
    UNIT_TO_MICROSECONDS = {
        "us": 1,
        "ms": 1000,
        "s": 1000000,
        "min": 60 * 1000000,
        "h": 60 * 60 * 1000000,
        "d": 24 * 60 * 60 * 1000000,
    }
    VALID_UNITS = set(UNIT_TO_MICROSECONDS)

    def __init__(self, module, param_name, value, default_unit, pg_ver=None, is_real=False):
        # We do not use all the parameters in every class
        # like default_unit, etc., but we need them to instantiate
        # classes in a standard manner
        self.module = module
        self.default_unit = default_unit
        self.is_real = is_real
        self.num_value, self.passed_unit, self.has_unit = self.__set(param_name, value)
        self.normalized = self.__normalize(self.num_value, self.passed_unit)

    def __normalize(self, num_value, passed_unit):
        if num_value == -1:
            # When disabled, some params have -1 as value
            return num_value

        value_in_unit = to_param_unit(num_value, passed_unit, self.default_unit, self.has_unit,
                                      self.is_real, ValueTime.UNITS, ValueTime.UNIT_TO_MICROSECONDS)
        return value_in_unit * ValueTime.UNIT_TO_MICROSECONDS[self.default_unit]

    def __set(self, param_name, value):
        return self.__validate(param_name, value)

    def __validate(self, param_name, value):
        num_part = None
        unit_part = None
        has_unit = True

        # When the value is like 1min
        if len(value) > 3 and value[-3:].isalpha():
            num_part = to_float(self.module, value[:-3])
            unit_part = value[-3:]

        # When the value is like 1ms
        elif len(value) > 2 and value[-2:].isalpha():
            num_part = to_float(self.module, value[:-2])
            unit_part = value[-2:]

        # When the value is like 1s
        elif len(value) > 1 and value[-1].isalpha():
            num_part = to_float(self.module, value[:-1])
            unit_part = value[-1]

        # When it doesn't contain a unit part
        # we set it as the unit defined for this
        # parameter in pg_catalog.pg_settings
        else:
            num_part = to_float(self.module, value)
            unit_part = self.default_unit
            has_unit = False

        if unit_part not in ValueTime.VALID_UNITS:
            val_err_msg = ('invalid value for parameter "%s": "%s", '
                           'Valid units for this parameter '
                           'are %s' % (param_name, value, ', '.join(ValueTime.VALID_UNITS)))
            self.module.fail_json(msg=val_err_msg)

        return (num_part, unit_part, has_unit)


class ValueMem():
    """Represents a memory-related parameter.

    The normalized value is in bytes, rounded as PostgreSQL stores it
    in the unit of the parameter (see to_param_unit).
    """
    # From the largest to the smallest unit, as in the conversion table of PostgreSQL
    UNITS = ("TB", "GB", "MB", "kB", "B")
    # If you pass anything else for memory-related param,
    # Postgres will show that only the following
    # units are acceptable
    VALID_UNITS = set(UNITS)

    # "8kB" is not accepted in values, but it is the unit
    # of some parameters in pg_catalog.pg_settings, e.g. shared_buffers
    UNIT_TO_BYTES = {
        "B": 1,
        "kB": 1 << 10,
        "8kB": 8 << 10,
        "MB": 1 << 20,
        "GB": 1 << 30,
        "TB": 1 << 40,
    }

    def __init__(self, module, param_name, value, default_unit, pg_ver=None):
        self.module = module
        self.default_unit = default_unit
        self.num_value, self.passed_unit, self.has_unit = self.__set(param_name, value)
        value_in_unit = to_param_unit(self.num_value, self.passed_unit, self.default_unit, self.has_unit,
                                      False, ValueMem.UNITS, ValueMem.UNIT_TO_BYTES)
        self.normalized = value_in_unit * ValueMem.UNIT_TO_BYTES[self.default_unit]

    def __set(self, param_name, value):
        return self.__validate(param_name, value)

    def __validate(self, param_name, value):
        num_part = None
        unit_part = None
        has_unit = True

        # When the value is like 1024MB
        if len(value) > 2 and value[-2:].isalpha():
            num_part = to_float(self.module, value[:-2])
            unit_part = value[-2:]

        # When the value is like 1024B
        elif len(value) > 1 and value[-1].isalpha():
            num_part = to_float(self.module, value[:-1])
            unit_part = value[-1]

        # When it doesn't contain a unit part
        # we set it as the unit defined for this
        # parameter in pg_catalog.pg_settings
        else:
            num_part = to_float(self.module, value)
            unit_part = self.default_unit
            has_unit = False

        if unit_part not in ValueMem.VALID_UNITS and unit_part != "8kB":
            val_err_msg = ('invalid value for parameter "%s": "%s", '
                           'Valid units for this parameter '
                           'are %s' % (param_name, value, ', '.join(ValueMem.VALID_UNITS)))
            self.module.fail_json(msg=val_err_msg)

        return (num_part, unit_part, has_unit)


def to_param_unit(num_value, unit, param_unit, has_unit, is_real, units, unit_sizes):
    """Convert a value to the unit of its parameter and round it as PostgreSQL stores it.

    units lists the units of one family (memory or time) from the largest to the
    smallest; unit_sizes gives the size of each unit in a common base.

    As convert_to_base_unit() in PostgreSQL's guc.c, a value with an explicit unit
    is first rounded to a multiple of the next smaller unit, e.g. 1.0001GB to
    1024MB. Integer parameters then keep the nearest whole number of their unit,
    as parse_int() does, e.g. 1500ms is stored as 2 for a parameter in seconds.
    Real parameters keep 6 significant digits, the precision pg_catalog.pg_settings
    shows them with.

    The multipliers are computed as one division of exact sizes, which gives the
    same floating-point values as PostgreSQL's conversion tables, and round()
    rounds halves to even, as rint() does.
    """
    value = num_value
    if has_unit:
        value = num_value * (unit_sizes[unit] / unit_sizes[param_unit])
        next_index = units.index(unit) + 1
        if next_index < len(units):
            step = unit_sizes[units[next_index]] / unit_sizes[param_unit]
            value = round(value / step) * step

    if is_real:
        return float('%g' % value)
    return int(round(value))


def to_float(module, value):
    """Tries to convert the value to float and
    fail gracefully when no success.
    """
    try:
        return float(value)
    except Exception:
        val_err_msg = "Value %s cannot be converted to float" % value
        module.fail_json(msg=val_err_msg)


def to_int(module, value):
    """Tries to convert the value to int and
    fail gracefully when no success.
    """
    try:
        return int(value)
    except Exception:
        val_err_msg = "Value %s cannot be converted to int" % value
        module.fail_json(msg=val_err_msg)


# Values of pg_catalog.pg_settings.source for a setting that applies to the
# current session only: ALTER ROLE/DATABASE ... SET (also ALL), connection options or SET.
# Such a setting overrides the one in the configuration files that ALTER SYSTEM changes.
SESSION_SOURCES = ('global', 'database', 'user', 'database user', 'client', 'session')

# pg_catalog.pg_settings shows the value of the socket of the current connection
# for these parameters (show hooks in PostgreSQL), e.g. 0 on a Unix-domain socket.
# reset_val holds the value the server uses.
CONNECTION_PARAMETERS = ('tcp_keepalives_idle', 'tcp_keepalives_interval',
                         'tcp_keepalives_count', 'tcp_user_timeout')

# Last entry for a parameter in the configuration files, the one that applies.
# Reading pg_catalog.pg_file_settings requires superuser by default.
# Parameter names are case-insensitive and pg_file_settings holds them as written
# in the file, e.g. "datestyle" for DateStyle.
FILE_SETTING_QUERY = ("SELECT setting, error FROM pg_catalog.pg_file_settings "
                      "WHERE pg_catalog.lower(name) = pg_catalog.lower(%s) ORDER BY seqno DESC LIMIT 1")


class ConfiguredValueError(Exception):
    """Raised when the module cannot read a value from the configuration files."""


class RaiseOnFailModule():
    """Wraps the module so that a value class raises ConfiguredValueError instead of failing.

    A value written by hand in postgresql.conf can have a form the value classes
    cannot read, e.g. a hexadecimal integer. Such a value does not match the desired one.
    """

    def __init__(self, module):
        self.module = module

    def fail_json(self, msg, **kwargs):
        raise ConfiguredValueError(msg)

    def __getattr__(self, name):
        return getattr(self.module, name)


# Run "SELECT DISTINCT unit FROM pg_catalog.pg_settings;"
# and extract memory-related ones
MEM_PARAM_UNITS = {"B", "kB", "8kB", "MB"}


# Run "SELECT DISTINCT unit FROM pg_catalog.pg_settings;"
# and extract time-related ones
TIME_PARAM_UNITS = {"min", "s", "ms"}


def build_value_class(module, param_name, value, unit, vartype, pg_ver):
    """ Choose a proper Value class based on vartype and/or unit,
    instantiate it and return the object.
    """
    if value == "-1":
        # In this case, it means that the setting is disabled
        # and we don't need to do any sophisticated normalization
        return ValueInt(module, param_name, value, unit)

    elif unit in TIME_PARAM_UNITS:
        # It can be of type integer or real, that's why
        # we don't have them under vartype == "integer"
        return ValueTime(module, param_name, value, unit, is_real=(vartype == "real"))

    elif vartype == "integer":
        if unit in MEM_PARAM_UNITS:
            return ValueMem(module, param_name, value, unit)

        else:
            return ValueInt(module, param_name, value, unit)

    elif vartype == "bool":
        return ValueBool(module, param_name, value, unit)

    elif vartype == "real":
        return ValueReal(module, param_name, value, unit)

    elif vartype == "string":
        return ValueString(module, param_name, value, unit, pg_ver)

    elif vartype == "enum":
        return ValueEnum(module, param_name, value, unit)


def str_contains_float(s):
    """Check if the string s contains float."""
    try:
        # Attempt to convert the string to a float
        num = float(s)

        # Check if the number is not an integer (has a decimal part)
        # We don't expect s to be anything but a string
        return '.' in s and num != int(num)

    except ValueError:
        # If it cannot be converted to a float, it's not a valid float
        return False


def convert_ret_vals(attrs):
    """Converts some ret values to numeric types."""
    if attrs["vartype"] not in ("integer", "real"):
        return attrs

    # The issue here is that a value can look like
    # integer in one column, but like float in another,
    # so let's check them all separately
    for elem in ("setting", "boot_val", "min_val", "max_val"):
        if str_contains_float(attrs[elem]):
            attrs[elem] = float(attrs[elem])
        else:
            try:
                attrs[elem] = int(attrs[elem])
            except ValueError:
                # Leave the attrs[elem] as-is, i.e. a string
                # This can happen when max_value of type real
                # is huge and written in scientific notation
                # e.g., 1.79769e+308 (as of 2025-05-14, this is the only one)
                # and it doesn't make sense to convert it as it'll be really huge
                # https://github.com/ansible-collections/community.postgresql/issues/853
                pass

    return attrs


class PgParam():
    """Represents a postgresql parameter.

    Provides attributes and method for operating
    on a corresponding parameter in the database
    like setting or resetting its value.

    If you're interested in adding other operations,
    add them in this class as methods.

    To represent values of particular types we use
    corresponding classes. For example for booleans
    we use ValueBool and for strings ValueString.
    The build_value_class function returns a proper
    class object based on the vartype column value
    for a particular parameter.
    To get types, run in your PG client
    SELECT DISTINCT vartype FROM pg_catalog.pg_settings;

    We can't predict what our users pass, so we need
    some kind of normalization of the values that we
    do in the value classes (not for every kind of parameter).
    """
    def __init__(self, module, cursor, name, pg_ver):
        self.module = module
        self.cursor = cursor
        self.name = name
        self.sql_name = '.'.join(pg_quote_name(part) for part in name.split('.'))
        self.pg_ver = pg_ver

        self.attrs = self.get_attrs()
        # For some type of context it's impossible
        # to change settings with ALTER SYSTEM and
        # for some service restart is required
        self.__check_param_context(self.attrs["context"])

        # When a parameter waits for a restart, pg_settings still shows
        # the running value, so compare with the value that will be applied
        # after the restart instead. Otherwise every run reports changed=true
        current_value = self.attrs["setting"]
        if self.attrs["pending_restart"]:
            pending_value = self.get_pending_value()
            if pending_value is not None:
                current_value = pending_value

        elif self.attrs["source"] in SESSION_SOURCES:
            current_value = self.get_system_value(
                "it is set for the current role or database, for all roles or for the session (source: %s)" % self.attrs["source"])

        # Return a proper value class based on vartype and unit
        # from a pg_catalog.pg_settings entry for a specific parameter
        self.init_value = build_value_class(self.module, self.name,
                                            current_value,
                                            self.attrs["unit"],
                                            self.attrs["vartype"],
                                            self.pg_ver)
        # Same object will be instantiated to compare
        # the desired and the current values
        self.desired_value = None

    def set(self, value):
        self.desired_value = build_value_class(self.module, self.name,
                                               value,
                                               self.attrs["unit"],
                                               self.attrs["vartype"],
                                               self.pg_ver)

        # Compare normalized values of the desired and the current
        # values to decide whether we need to do any real job
        if self.desired_value.normalized == self.init_value.normalized:
            return False

        # pg_settings can show another form of the value set (see is_configured)
        if self.is_configured():
            # The files can hold a value the server has not loaded yet. A parameter
            # that needs a restart already runs with it (see is_configured)
            if self.attrs["context"] != "postmaster":
                self.__reload_conf()
            return False

        query = self.__construct_alter_system_query(value)
        self.__exec_set_sql(query)
        return True

    def reset(self):
        # As the value is "_RESET", i.e. a string, and
        # the module always return changed=true, we just instantiate
        # the desired value as if it would be a value of string type
        self.desired_value = ValueString(self.module, self.name,
                                         "_RESET",
                                         self.attrs["unit"],
                                         self.pg_ver)
        # Because the result of running "ALTER SYSTEM RESET param;"
        # is always a removal of the line from postgresql.auto.conf
        # this will always run the command to ensure the removal
        # and report changed=true
        query = "ALTER SYSTEM RESET %s" % self.sql_name
        self.__exec_set_sql(query)
        return True

    def get_attrs(self):
        query = ("SELECT setting, reset_val, unit, context, vartype, enumvals, "
                 "boot_val, min_val, max_val, pending_restart, source "
                 "FROM pg_catalog.pg_settings where name = %s")
        res = self.__exec_sql(query, (self.name,))
        # You can uncomment the line below while debugging
        # to see what DB actually returns for the parameter
        # executed_queries.append(res[0])
        if not res:
            self.module.fail_json(msg="Parameter %s does not exist" % self.name)

        attrs = dict(res[0])
        reset_val = attrs.pop("reset_val")
        if self.name == "archive_command" and attrs["setting"] == "(disabled)":
            # While archive_mode is off, pg_settings shows "(disabled)" instead of the value.
            # reset_val holds the value the server uses, from the configuration files or the
            # command line, so it is compared with the desired value and reported in diff.
            attrs["setting"] = reset_val

        elif self.name in CONNECTION_PARAMETERS:
            attrs["setting"] = reset_val

        return attrs

    def get_pending_value(self):
        # The last entry in the configuration files wins.
        # Reading pg_catalog.pg_file_settings requires superuser
        # by default, so return None if it is not possible
        try:
            self.cursor.execute(FILE_SETTING_QUERY, (self.name,))
            res = self.cursor.fetchall()
        except Exception:
            return None

        if not res:
            return None

        return res[0]["setting"]

    def get_file_entry(self):
        """Return the setting and the error of a parameter in the configuration files.

        It is the last entry in the configuration files, or the default value
        if no file sets the parameter. Return None if pg_catalog.pg_file_settings
        cannot be read.
        """
        try:
            self.cursor.execute(FILE_SETTING_QUERY, (self.name,))
            res = self.cursor.fetchall()
        except Exception:
            return None

        if not res:
            return {"setting": self.attrs["boot_val"], "error": None}

        return res[0]

    def is_configured(self):
        """Return True if the desired value matches the value set in the configuration files.

        pg_catalog.pg_settings can show a value in another form than the one set:
        - an enum alias as its canonical name: on for true, yes or 1, debug2 for debug,
          replica for hot_standby, the compression method for wal_compression=on;
        - a string as PostgreSQL rewrites it: ISO, DMY for DateStyle=iso, dmy,
          Europe/Rome for TimeZone=europe/rome, non-ASCII characters of cluster_name
          and application_name as \\xNN;
        - a value PostgreSQL computes or adjusts: wal_buffers=-1, the SLRU buffers set to 0,
          io_max_concurrency=-1, autovacuum_work_mem and wal_buffers below their minimum.
        ALTER SYSTEM would write the same value again, so the parameter is unchanged.
        """
        entry = self.get_file_entry()
        if entry is None or not self.__is_desired(entry["setting"]):
            return False

        if entry["error"]:
            # PostgreSQL rejects the value, or it differs from the running value of
            # a parameter that needs a restart. The exception is a value computed at
            # start, e.g. transaction_buffers=0: it has the error although it is in use.
            return self.attrs["source"] == "override" and self.__is_desired(self.attrs["boot_val"])

        return True

    def __is_desired(self, value):
        """Return True if value is the desired one, False if it differs or cannot be read."""
        try:
            value_obj = build_value_class(RaiseOnFailModule(self.module), self.name,
                                          value,
                                          self.attrs["unit"],
                                          self.attrs["vartype"],
                                          self.pg_ver)
        except ConfiguredValueError:
            return False

        return value_obj.normalized == self.desired_value.normalized

    def get_system_value(self, reason):
        """Return the server value of a parameter when pg_catalog.pg_settings does not show it.

        It is the last entry in the configuration files, or the default value
        if no file sets the parameter. If pg_catalog.pg_file_settings cannot be
        read, warn with the reason why pg_settings is not used and return the
        value pg_settings shows.
        """
        entry = self.get_file_entry()
        if entry is None:
            self.module.warn("pg_catalog.pg_settings does not show the server value of %s: %s. "
                             "pg_catalog.pg_file_settings cannot be read, so the desired value is "
                             "compared with the value pg_catalog.pg_settings shows."
                             % (self.name, reason))
            return self.attrs["setting"]

        return entry["setting"]

    def __construct_alter_system_query(self, value):
        if param_is_guc_list_quote(self.pg_ver, self.name):
            # PostgreSQL quotes each element of these parameters as an identifier
            # when it stores the value, so each element is a separate literal:
            # 'one, "two"' -> 'one','two'. An empty list is passed as '',
            # which PostgreSQL stores as '""'.
            elements = split_guc_list(value) or ['']
            sql_value = ','.join(pg_quote_literal(elem) for elem in elements)

        elif self.pg_ver >= 140000:
            # Any other value, including a list such as log_destination,
            # is passed as one literal: PostgreSQL splits list values itself
            sql_value = pg_quote_literal(value)

        else:
            sql_value = value

        return "ALTER SYSTEM SET %s = %s" % (self.sql_name, sql_value)

    def __check_param_context(self, context):
        if context == "internal":
            msg = ("%s cannot be changed (internal context). "
                   "See https://www.postgresql.org/docs/current/"
                   "runtime-config-preset.html" % self.name)
            self.module.fail_json(msg=msg)

    def __exec_sql(self, query, params=()):
        """Execute a query that is supposed to return something."""
        try:
            self.cursor.execute(query, params)
            res = self.cursor.fetchall()
            if res:
                return res
        except Exception as e:
            msg = "Cannot execute SQL '%s': %s" % (query, to_native(e))
            self.module.fail_json(msg=msg)
            self.cursor.close()
        return None

    def __exec_set_sql(self, query):
        """Execute ALTER SYSTEM kind of queries."""
        try:
            executed_queries.append(query)
            if not self.module.check_mode:
                self.cursor.execute(query)
        except Exception as e:
            self.module.fail_json(msg="Cannot set %s: %s" % (self.name, to_native(e)))

        self.__reload_conf()

    def __reload_conf(self):
        """Make the server load the configuration files."""
        try:
            query = "SELECT pg_reload_conf()"
            executed_queries.append(query)
            if not self.module.check_mode:
                self.cursor.execute(query)
        except Exception as e:
            self.module.fail_json(msg="Cannot run 'SELECT pg_reload_conf()': %s" % to_native(e))


def build_ret_attrs(param_attrs):
    """Extracts and returns immutable attributes
    that we return to users as the attrs return value.
    """
    return {
        "context": param_attrs["context"],
        "boot_val": param_attrs["boot_val"],
        "enumvals": param_attrs["enumvals"],
        "unit": param_attrs["unit"],
        "vartype": param_attrs["vartype"],
        "min_val": param_attrs["min_val"],
        "max_val": param_attrs["max_val"],
    }


def build_ret_diff(param_attrs_before, param_attrs_after):
    """Extracts and returns mutable attributes
    that we return to users as the diff return value.
    """
    return {
        "before": {
            "setting": param_attrs_before["setting"],
            "pending_restart": param_attrs_before["pending_restart"],
        },
        "after": {
            "setting": param_attrs_after["setting"],
            "pending_restart": param_attrs_after["pending_restart"],
        }
    }

# ===========================================
# Module execution.
#


def main():
    argument_spec = postgres_common_argument_spec()
    argument_spec.update(
        param=dict(type='str', required=True),
        login_db=dict(type='str'),
        value=dict(type='str', required=True),
        session_role=dict(type='str'),
        trust_input=dict(type='bool', default=True),
    )
    module = AnsibleModule(
        argument_spec=argument_spec,
        supports_check_mode=True,
    )

    # Normalize once, before parameter-specific checks and metadata lookups.
    param = pg_unquote_name(module.params['param'])
    value = module.params['value']
    session_role = module.params['session_role']
    trust_input = module.params['trust_input']

    # There's at least one param that doesn't
    # work well with ALTER SYSTEM SET.
    # Add more to this function if you see any
    check_problematic_params(module, param, value)

    if not trust_input:
        # Check input for potentially dangerous elements
        check_input(module, module.params['param'], value, session_role)

    # Ensure psycopg libraries are available before connecting to DB
    ensure_required_libs(module)
    conn_params = get_conn_params(module, module.params, warn_db_default=False)
    db_connection, dummy = connect_to_db(module, conn_params, autocommit=True)
    cursor = db_connection.cursor(**pg_cursor_args)

    # Get and check server version
    pg_ver = get_server_version(db_connection)
    check_pg_version(module, pg_ver)

    # We assume nothing has changed by default
    changed = False

    # Instantiate the object
    pg_param = PgParam(module, cursor, param, pg_ver)

    # When we need to reset the value by running
    # "ALTER SYSTEM RESET param;".
    # setting up a regular value first
    if value == "_RESET":
        changed = pg_param.reset()

    # This is the default case when we need to run
    # "ALTER SYSTEM SET param = 'value';",
    # i.e., it's not the above cases
    else:
        changed = pg_param.set(value)

    # Fetch info again to get diff.
    # It doesn't see the changes w/o reconnect
    cursor.close()
    db_connection.close()
    db_connection, dummy = connect_to_db(module, conn_params, autocommit=True)
    cursor = db_connection.cursor(**pg_cursor_args)
    # Instantiate another object to get the latest attrs
    pg_param_after = PgParam(module, cursor, param, pg_ver)

    # Make sure if there any difference between
    # the attrs in the diff, report changed
    changed = pg_param.attrs != pg_param_after.attrs or changed

    # Disconnect
    cursor.close()
    db_connection.close()

    # Convert ret values, then populate attrs and diff
    pg_param.attrs = convert_ret_vals(pg_param.attrs)
    pg_param_after.attrs = convert_ret_vals(pg_param_after.attrs)
    # Attributes are immutable (in the context of this module at least),
    # so we put them separately, not as a part of diff
    immut_attrs = build_ret_attrs(pg_param.attrs)
    diff = build_ret_diff(pg_param.attrs, pg_param_after.attrs)

    module.exit_json(
        attrs=immut_attrs,
        changed=changed,
        executed_queries=executed_queries,
        diff=diff,
        restart_required=diff["after"]["pending_restart"],
        # FOR DEBUGGING you can return the information below if needed.
        # If yes, create an empty dict called debug first
        # debug["value_class_value"]=pg_param.init_value.num_value,
        # debug["value_class_unit"]=pg_param.init_value.passed_unit,
        # debug["value_class_normalized"]=pg_param.init_value.normalized,
        # debug["desir_class_value"]=pg_param.desired_value.num_value,
        # debug["desir_class_unit"]=pg_param.desired_value.passed_unit,
        # debug["desir_class_normalized"]=pg_param.desired_value.normalized,
    )


if __name__ == '__main__':
    main()
