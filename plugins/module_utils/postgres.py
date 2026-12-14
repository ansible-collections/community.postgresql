# This code is part of Ansible, but is an independent component.
# This particular file snippet, and this file snippet only, is BSD licensed.
# Modules you write using this snippet, which is embedded dynamically by Ansible
# still belong to the author of the module, and may assign their own license
# to the complete work.
#
# Copyright (c), Ted Timmons <ted@timmons.me>, 2017.
# Most of this was originally added by other creators in the postgresql_user module.
#
# Simplified BSD License (see simplified_bsd.txt or https://opensource.org/licenses/BSD-2-Clause)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

from datetime import date, timedelta, datetime
from decimal import Decimal
from os import environ

from ansible.module_utils.common.text.converters import to_native
from ansible.module_utils.basic import missing_required_lib
from ansible_collections.community.postgresql.plugins.module_utils.version import \
    LooseVersion

psycopg = None  # This line is needed for unit tests
psycopg2 = None  # This line is needed for unit tests
pg_cursor_args = None  # This line is needed for unit tests
PSYCOPG_VERSION = LooseVersion("0.0")  # This line is needed for unit tests

try:
    import psycopg
    from psycopg import ClientCursor
    from psycopg.rows import dict_row

    from psycopg.types.datetime import DateLoader, TimestampLoader, TimestamptzLoader
    from psycopg.types.string import TextLoader

    # We need Psycopg 3 to be at least 3.1.0 because we need Client-side-binding cursors
    # When a Linux distribution provides both Psycopg2 and Psycopg 3.0 we will use Psycopg2
    PSYCOPG_VERSION = LooseVersion(psycopg.__version__)
    if PSYCOPG_VERSION < LooseVersion("3.1"):
        raise ImportError
    HAS_PSYCOPG = True
    pg_cursor_args = {"row_factory": psycopg.rows.dict_row}
except ImportError:
    try:
        import psycopg2
        psycopg = psycopg2
        from psycopg2.extras import DictCursor
        PSYCOPG_VERSION = LooseVersion(psycopg2.__version__)
        HAS_PSYCOPG = True
        pg_cursor_args = {"cursor_factory": DictCursor}
    except ImportError:
        HAS_PSYCOPG = False

TYPES_NEED_TO_CONVERT = (Decimal, timedelta, list, tuple, dict)

# Built-in types that the drivers load as Python objects that Ansible cannot return:
# their values are read as text, as PostgreSQL prints them, and arrays of them as
# lists of strings. Name: (OID, array OID), from the pg_type catalog.
TYPES_LOADED_AS_TEXT = {
    'bytea': (17, 1001),
    'int4range': (3904, 3905),
    'int8range': (3926, 3927),
    'numrange': (3906, 3907),
    'daterange': (3912, 3913),
    'tsrange': (3908, 3909),
    'tstzrange': (3910, 3911),
}

# Built-in types that only psycopg 3 loads as Python objects: with psycopg 3 their
# values are read as text and arrays of them as lists of strings. psycopg2 returns
# their values as text already, and arrays of them as it does for any array (a list
# for inet and cidr, a single string for the others), so it is left unchanged.
# Name: OID, from the pg_type catalog.
TYPES_LOADED_AS_TEXT_PSYCOPG3 = {
    'uuid': 2950,
    'inet': 869,
    'cidr': 650,
    'int4multirange': 4451,
    'int8multirange': 4536,
    'nummultirange': 4532,
    'datemultirange': 4535,
    'tsmultirange': 4533,
    'tstzmultirange': 4534,
}


if PSYCOPG_VERSION >= LooseVersion("3"):
    # Infinite dates and timestamps are loaded as the largest and smallest values
    # that Python can represent, as psycopg2 does.
    class InfDateLoader(DateLoader):
        def load(self, data):
            if data == b"infinity":
                return date.max
            elif data == b"-infinity":
                return date.min
            else:
                return super().load(data)

    class InfTimestampLoader(TimestampLoader):
        def load(self, data):
            if data == b"infinity":
                return datetime.max
            elif data == b"-infinity":
                return datetime.min
            else:
                return super().load(data)

    class InfTimestamptzLoader(TimestamptzLoader):
        def load(self, data):
            if data == b"infinity":
                return datetime.max
            elif data == b"-infinity":
                return datetime.min
            else:
                return super().load(data)

    psycopg.adapters.register_loader("date", InfDateLoader)
    psycopg.adapters.register_loader("timestamp", InfTimestampLoader)
    psycopg.adapters.register_loader("timestamptz", InfTimestamptzLoader)


def postgres_common_argument_spec():
    """
    Return a dictionary with connection options.

    The options are commonly used by most of PostgreSQL modules.
    """
    # Getting a dictionary of environment variables
    env_vars = environ

    return dict(
        login_user=dict(
            default='postgres' if not env_vars.get("PGUSER") else env_vars.get("PGUSER"),
            aliases=['login'], deprecated_aliases=[
                {
                    'name': 'login',
                    'version': '5.0.0',
                    'collection_name': 'community.postgresql',
                }
            ],
        ),
        login_password=dict(default='', no_log=True),
        login_host=dict(default='', aliases=['host'], deprecated_aliases=[
            {
                'name': 'host',
                'version': '5.0.0',
                'collection_name': 'community.postgresql',
            }],
        ),
        login_unix_socket=dict(default='', aliases=['unix_socket'], deprecated_aliases=[
            {
                'name': 'unix_socket',
                'version': '5.0.0',
                'collection_name': 'community.postgresql',
            }],
        ),
        login_port=dict(
            type='int',
            default=int(env_vars.get("PGPORT", 5432)),
            aliases=['port'], deprecated_aliases=[
                {
                    'name': 'port',
                    'version': '5.0.0',
                    'collection_name': 'community.postgresql',
                }
            ],
        ),
        ssl_mode=dict(
            default='prefer',
            choices=[
                'allow',
                'disable',
                'prefer',
                'require',
                'verify-ca',
                'verify-full'
            ]
        ),
        ca_cert=dict(aliases=['ssl_rootcert']),
        ssl_cert=dict(type='path'),
        ssl_key=dict(type='path'),
        connect_params=dict(default={}, type='dict'),
    )


def ensure_required_libs(module):
    """Check required libraries."""
    if not HAS_PSYCOPG:
        # TODO: Should we raise it as psycopg? That will be a breaking change
        module.fail_json(msg=missing_required_lib('psycopg2'))

    elif PSYCOPG_VERSION < LooseVersion("2.5.1"):
        module.warn("psycopg should be at least 2.5.1 to support all modules functionality")

    if module.params.get('ca_cert') and PSYCOPG_VERSION < LooseVersion('2.4.3'):
        module.fail_json(msg='psycopg2 must be at least 2.4.3 in order to use the ca_cert parameter')


def connect_to_db(module, conn_params, autocommit=False, fail_on_conn=True):
    """Connect to a PostgreSQL database.

    Return a tuple containing a psycopg connection object and error message / None.

    Args:
        module (AnsibleModule) -- object of ansible.module_utils.basic.AnsibleModule class
        conn_params (dict) -- dictionary with connection parameters

    Kwargs:
        autocommit (bool) -- commit automatically (default False)
        fail_on_conn (bool) -- fail if connection failed or just warn and return None (default True)
    """

    db_connection = None
    conn_err = None
    try:
        if PSYCOPG_VERSION >= LooseVersion("3.0"):
            conn_params["autocommit"] = autocommit
            conn_params["cursor_factory"] = ClientCursor
            conn_params["row_factory"] = dict_row
            db_connection = psycopg.connect(**conn_params)
        else:
            db_connection = psycopg2.connect(**conn_params)
            if autocommit:
                if PSYCOPG_VERSION >= LooseVersion("2.4.2"):
                    db_connection.set_session(autocommit=True)
                else:
                    db_connection.set_isolation_level(psycopg2.extensions.ISOLATION_LEVEL_AUTOCOMMIT)

        # Switch role, if specified:
        if module.params.get('session_role'):
            if PSYCOPG_VERSION >= LooseVersion("3.0"):
                cursor = db_connection.cursor(row_factory=psycopg.rows.dict_row)
            else:
                cursor = db_connection.cursor(cursor_factory=psycopg2.extras.DictCursor)

            try:
                cursor.execute('SET ROLE "%s"' % module.params['session_role'])
            except Exception as e:
                module.fail_json(msg="Could not switch role: %s" % to_native(e))
            finally:
                cursor.close()

        # Ensure proper datestyle, only supported in psycopg 3
        if PSYCOPG_VERSION >= LooseVersion("3.0"):
            cursor = db_connection.cursor(row_factory=psycopg.rows.dict_row)
            try:
                cursor.execute('SET datestyle TO iso')
            except Exception as e:
                module.fail_json(msg="Could not set date style: %s" % to_native(e))
            finally:
                cursor.close()

    except TypeError as e:
        if 'sslrootcert' in e.args[0]:
            module.fail_json(msg='Postgresql server must be at least '
                                 'version 8.4 to support sslrootcert')

        conn_err = to_native(e)

    except Exception as e:
        conn_err = to_native(e)

    if conn_err is not None:
        if fail_on_conn:
            module.fail_json(msg="unable to connect to database: %s" % conn_err)
        else:
            module.warn("PostgreSQL server is unavailable: %s" % conn_err)
            db_connection = None

    return db_connection, conn_err


def exec_sql(obj, query, query_params=None, return_bool=False, add_to_executed=True, dont_exec=False):
    """Execute SQL.

    Auxiliary function for PostgreSQL user classes.

    Returns a query result if possible or a boolean value.

    Args:
        obj (obj) -- must be an object of a user class.
            The object must have module (AnsibleModule class object) and
            cursor (psycopg cursor object) attributes
        query (str) -- SQL query to execute

    Kwargs:
        query_params (dict or tuple) -- Query parameters to prevent SQL injections,
            could be a dict or tuple
        return_bool (bool) -- return True instead of rows if a query was successfully executed.
            It's necessary for statements that don't return any result like DDL queries (default False).
        add_to_executed (bool) -- append the query to obj.executed_queries attribute
        dont_exec (bool) -- used with add_to_executed=True to generate a query, add it
            to obj.executed_queries list and return True (default False)
    """

    if dont_exec:
        # This is usually needed to return queries in check_mode
        # without execution
        query = obj.cursor.mogrify(query, query_params)
        if add_to_executed:
            obj.executed_queries.append(query)

        return True

    try:
        if query_params is not None:
            obj.cursor.execute(query, query_params)
        else:
            obj.cursor.execute(query)

        if add_to_executed:
            if query_params is not None:
                obj.executed_queries.append(obj.cursor.mogrify(query, query_params))
            else:
                obj.executed_queries.append(query)

        if not return_bool:
            res = obj.cursor.fetchall()
            return res
        return True
    except Exception as e:
        obj.module.fail_json(msg="Cannot execute SQL '%s': %s" % (query, to_native(e)))
    return False


def get_conn_params(module, params_dict, warn_db_default=True, dbname=None):
    """Get connection parameters from the passed dictionary.

    Return a dictionary with parameters to connect to PostgreSQL server.

    Args:
        module (AnsibleModule) -- object of ansible.module_utils.basic.AnsibleModule class
        params_dict (dict) -- dictionary with variables

    Kwargs:
        warn_db_default (bool) -- warn that the default DB is used (default True)
        dbname (str) -- database chosen by the calling module, for example
            to visit each database in turn; it overrides the database given in
            params_dict, connect_params included (default None)
    """

    # To use defaults values, keyword arguments must be absent, so
    # check which values are empty and don't include in the return dictionary
    params_map = {
        "login_host": "host",
        "login_user": "user",
        "login_password": "password",
        "login_port": "port",
        "ssl_mode": "sslmode",
        "ca_cert": "sslrootcert",
        "ssl_cert": "sslcert",
        "ssl_key": "sslkey",
    }

    # psycopg2 older than 2.7.0 documents "database" as the keyword argument
    # for the database name; newer drivers use the libpq name "dbname".
    if PSYCOPG_VERSION >= LooseVersion("2.7.0"):
        db_key = 'dbname'
    else:
        db_key = 'database'

    # The database parameter name might be different in the modules:
    for key in ('db', 'database', 'login_db'):
        if params_dict.get(key):
            params_map[key] = db_key
            break
    else:
        if warn_db_default and dbname is None:
            module.warn('Database name has not been passed, '
                        'used default database to connect to.')

    kw = dict((params_map[k], v) for (k, v) in params_dict.items()
              if k in params_map and v != '' and v is not None)

    # If a login_unix_socket is specified, incorporate it here.
    is_localhost = False
    if 'host' not in kw or kw['host'] in [None, 'localhost']:
        is_localhost = True

    if is_localhost and params_dict["login_unix_socket"] != "":
        kw["host"] = params_dict["login_unix_socket"]

    # If connect_params is specified, merge it together
    if params_dict.get("connect_params"):
        kw.update(params_dict["connect_params"])

    # connect_params may name the database with either key. Keep only the key
    # the driver expects: psycopg2 2.7.0 and later refuse both keys together,
    # and psycopg 3 does not accept "database".
    if dbname is not None:
        kw.pop('dbname', None)
        kw.pop('database', None)
        kw[db_key] = dbname

    return kw


class PgRole():
    def __init__(self, module, cursor, name):
        self.module = module
        self.cursor = cursor
        self.name = name
        self.memberof = self.__fetch_members()

    def __fetch_members(self):
        query = ("SELECT ARRAY(SELECT b.rolname FROM "
                 "pg_catalog.pg_auth_members m "
                 "JOIN pg_catalog.pg_roles b ON (m.roleid = b.oid) "
                 "WHERE m.member = r.oid) "
                 "FROM pg_catalog.pg_roles r "
                 "WHERE r.rolname = %(dst_role)s")

        res = exec_sql(self, query, query_params={'dst_role': self.name},
                       add_to_executed=False)
        if res:
            return res[0]["array"]
        else:
            return []


class PgMembership(object):
    def __init__(self, module, cursor, groups, target_roles, fail_on_role=True):
        self.module = module
        self.cursor = cursor
        self.target_roles = [r.strip() for r in target_roles]
        self.groups = [r.strip() for r in groups]
        self.executed_queries = []
        self.granted = {}
        self.revoked = {}
        self.fail_on_role = fail_on_role
        self.non_existent_roles = []
        self.changed = False
        self.__check_roles_exist()

    def grant(self):
        for group in self.groups:
            self.granted[group] = []

            for role in self.target_roles:
                role_obj = PgRole(self.module, self.cursor, role)
                # If role is in a group now, pass:
                if group in role_obj.memberof:
                    continue

                query = 'GRANT "%s" TO "%s"' % (group, role)
                self.changed = exec_sql(self, query, return_bool=True)

                if self.changed:
                    self.granted[group].append(role)

        return self.changed

    def revoke(self):
        for group in self.groups:
            self.revoked[group] = []

            for role in self.target_roles:
                role_obj = PgRole(self.module, self.cursor, role)
                # If role is not in a group now, pass:
                if group not in role_obj.memberof:
                    continue

                query = 'REVOKE "%s" FROM "%s"' % (group, role)
                self.changed = exec_sql(self, query, return_bool=True)

                if self.changed:
                    self.revoked[group].append(role)

        return self.changed

    def match(self):
        for role in self.target_roles:
            role_obj = PgRole(self.module, self.cursor, role)

            desired_groups = set(self.groups)
            current_groups = set(role_obj.memberof)
            # 1. Get groups that the role is member of but not in self.groups and revoke them
            groups_to_revoke = current_groups - desired_groups
            for group in groups_to_revoke:
                query = 'REVOKE "%s" FROM "%s"' % (group, role)
                self.changed = exec_sql(self, query, return_bool=True)
                if group in self.revoked:
                    self.revoked[group].append(role)
                else:
                    self.revoked[group] = [role]

            # 2. Filter out groups that in self.groups and
            # the role is already member of and grant the rest
            groups_to_grant = desired_groups - current_groups
            for group in groups_to_grant:
                query = 'GRANT "%s" TO "%s"' % (group, role)
                self.changed = exec_sql(self, query, return_bool=True)
                if group in self.granted:
                    self.granted[group].append(role)
                else:
                    self.granted[group] = [role]

        return self.changed

    def __check_roles_exist(self):
        if self.groups:
            existent_groups = self.__roles_exist(self.groups)

            for group in self.groups:
                if group not in existent_groups:
                    if self.fail_on_role:
                        self.module.fail_json(msg="Role %s does not exist" % group)
                    else:
                        self.module.warn("Role %s does not exist, pass" % group)
                        self.non_existent_roles.append(group)

        existent_roles = self.__roles_exist(self.target_roles)
        for role in self.target_roles:
            if role not in existent_roles:
                if self.fail_on_role:
                    self.module.fail_json(msg="Role %s does not exist" % role)
                else:
                    self.module.warn("Role %s does not exist, pass" % role)

                if role not in self.groups:
                    self.non_existent_roles.append(role)

                else:
                    if self.fail_on_role:
                        self.module.exit_json(msg="Role role '%s' is a member of role '%s'" % (role, role))
                    else:
                        self.module.warn("Role role '%s' is a member of role '%s', pass" % (role, role))

        # Update role lists, excluding non existent roles:
        if self.groups:
            self.groups = [g for g in self.groups if g not in self.non_existent_roles]

        self.target_roles = [r for r in self.target_roles if r not in self.non_existent_roles]

    def __roles_exist(self, roles):
        tmp = ["'" + x + "'" for x in roles]
        query = "SELECT rolname FROM pg_roles WHERE rolname IN (%s)" % ','.join(tmp)
        return [x["rolname"] for x in exec_sql(self, query, add_to_executed=False)]


def set_search_path(module, cursor, search_path):
    """Set session's search_path.

    The schema names follow the rules of search_path in postgresql.conf: an
    unquoted name is folded to lower case, a name in double quotes is taken as
    written, and $user stands for the current user's schema. A name written as a
    single-quoted string literal is taken as written, as SET search_path does.
    The value is passed to set_config() as a query parameter, so it is never
    parsed as SQL. Fails the module if PostgreSQL rejects the value.

    Args:
        module (AnsibleModule) -- object of ansible.module_utils.basic.AnsibleModule class
        cursor (Psycopg cursor): Database cursor object.
        search_path (list): Schema names.
    """
    names = []
    for name in search_path:
        name = name.strip(' ')
        if len(name) > 1 and name.startswith("'") and name.endswith("'"):
            name = '"%s"' % name[1:-1].replace("''", "'").replace('"', '""')
        names.append(name)

    try:
        cursor.execute("SELECT pg_catalog.set_config('search_path', %(value)s, false)",
                       {'value': ', '.join(names)})
    except Exception as e:
        module.fail_json(msg="Could not set search_path: %s" % to_native(e))


def convert_elements_to_pg_arrays(obj):
    """Convert list elements of the passed object
    to PostgreSQL arrays represented as strings.

    Args:
        obj (dict or list): Object whose elements need to be converted.

    Returns:
        obj (dict or list): Object with converted elements.
    """
    if isinstance(obj, dict):
        for (key, elem) in obj.items():
            if isinstance(elem, list):
                obj[key] = list_to_pg_array(elem)

    elif isinstance(obj, list):
        for i, elem in enumerate(obj):
            if isinstance(elem, list):
                obj[i] = list_to_pg_array(elem)

    return obj


def list_to_pg_array(elem):
    """Convert the passed list to PostgreSQL array
    represented as a string.

    A list of lists becomes a multidimensional array: [[1, 2], [3, 4]] is
    passed as '{{1, 2}, {3, 4}}'. A list that only wraps another list is
    passed as the inner list: [[1, 2, 3]] is passed as '{1, 2, 3}'.

    Args:
        elem (list): List that needs to be converted.

    Returns:
        elem (str): String representation of PostgreSQL array.
    """
    while len(elem) == 1 and isinstance(elem[0], list):
        elem = elem[0]

    return pg_array_element(elem)


def pg_array_element(item):
    """Render one element of a list as an element of a PostgreSQL array literal.

    A string is double-quoted, None becomes an unquoted NULL (the SQL null
    value; a quoted "NULL" would be the four-letter string), a list becomes
    a sub-array in braces, and any other value is rendered with str().

    Args:
        item: Element of the list that is converted.

    Returns:
        item (str): The element as it appears in the array literal.
    """
    if item is None:
        return 'NULL'
    if isinstance(item, str):
        return quote_pg_array_string(item)
    if isinstance(item, list):
        return '{' + ', '.join(pg_array_element(sub_item) for sub_item in item) + '}'
    return str(item)


def quote_pg_array_string(item):
    """Quote the passed string as an element of a PostgreSQL array literal.

    Inside an array literal, an element is quoted with double quotes,
    and a backslash escapes a double quote or a backslash.
    Single quotes have no special meaning there.

    Args:
        item (str): String that needs to be quoted.

    Returns:
        item (str): Double-quoted string with double quotes and backslashes escaped.
    """
    return '"' + item.replace('\\', '\\\\').replace('"', '\\"') + '"'


def load_values_as_text(conn):
    """Make the connection return the values of some types as text.

    Used by the modules that return the rows of arbitrary queries: Ansible cannot
    return the objects the drivers build for these types (bytes, UUID, IP addresses,
    ranges). See TYPES_LOADED_AS_TEXT and TYPES_LOADED_AS_TEXT_PSYCOPG3.

    Args:
        conn (psycopg.Connection) -- Psycopg connection object.
    """
    oids = [oid for (oid, array_oid) in TYPES_LOADED_AS_TEXT.values()]
    array_oids = [array_oid for (oid, array_oid) in TYPES_LOADED_AS_TEXT.values()]

    if PSYCOPG_VERSION >= LooseVersion("3.0"):
        # Array loaders use the loader registered for their element type.
        for oid in oids + list(TYPES_LOADED_AS_TEXT_PSYCOPG3.values()):
            conn.adapters.register_loader(oid, TextLoader)
    else:
        as_text = psycopg2.extensions.new_type(tuple(oids), 'ANSIBLE_TEXT', lambda value, cursor: value)
        as_text_array = psycopg2.extensions.new_array_type(tuple(array_oids), 'ANSIBLE_TEXT_ARRAY', as_text)
        psycopg2.extensions.register_type(as_text, conn)
        psycopg2.extensions.register_type(as_text_array, conn)


def convert_to_supported(val):
    """Convert a value fetched from the database to a type that Ansible can return.

    Decimal becomes float and timedelta becomes str. The elements of lists
    (arrays), tuples (returned as lists) and dicts are converted the same way.

    Args:
        val (any) -- Any value fetched from database.

    Returns value of appropriate type.
    """
    if isinstance(val, Decimal):
        return float(val)

    elif isinstance(val, timedelta):
        return str(val)

    elif isinstance(val, (list, tuple)):
        return [convert_to_supported(item) for item in val]

    elif isinstance(val, dict):
        return dict((key, convert_to_supported(item)) for (key, item) in val.items())

    return val  # By default returns the same value


def get_server_version(conn):
    """Get server version.

    Args:
        conn (psycopg.Connection) -- Psycopg connection object.

    Returns server version (int).
    """
    if PSYCOPG_VERSION >= LooseVersion("3.0.0"):
        return conn.info.server_version
    else:
        return conn.server_version


def get_client_encoding(conn):
    """Get the Python codec of the connection's client encoding.

    The client encoding is the one set with the encoding option of a module,
    or the database encoding. psycopg2 returns the queries built by mogrify()
    as bytes in this encoding.

    Args:
        conn (psycopg.Connection) -- Psycopg connection object.

    Returns the codec name (str), e.g. 'utf-8' or 'iso8859_1'.
    """
    if PSYCOPG_VERSION >= LooseVersion("3.0"):
        return conn.info.encoding
    else:
        return psycopg2.extensions.encodings[conn.encoding]


def set_autocommit(conn, autocommit):
    """Set autocommit.

    Args:
        conn (psycopg.Connection) -- Psycopg connection object.
        autocommit -- bool.
    """
    if PSYCOPG_VERSION >= LooseVersion("2.4.2"):
        conn.autocommit = autocommit
    else:
        if autocommit:
            conn.set_isolation_level(psycopg2.extensions.ISOLATION_LEVEL_AUTOCOMMIT)
        else:
            conn.set_isolation_level(psycopg2.extensions.ISOLATION_LEVEL_READ_COMMITTED)


def get_comment(cursor, obj_type, obj_name):
    """Get DB object's comment.

    Args:
        cursor (Psycopg cursor) -- Database cursor object.
        obj_name (str) -- DB object name to get comment from.
        obj_type (str) -- Object type.

    Returns object's comment (str) if present or None.
    """
    query = ''
    if obj_type == 'role':
        query = ("SELECT pg_catalog.shobj_description(r.oid, 'pg_authid') AS comment "
                 "FROM pg_catalog.pg_roles AS r "
                 "WHERE r.rolname = %(obj_name)s")
    elif obj_type == 'extension':
        query = ("SELECT pg_catalog.obj_description(e.oid, 'pg_extension') AS comment "
                 "FROM pg_catalog.pg_extension AS e "
                 "WHERE e.extname = %(obj_name)s")

    cursor.execute(query, {'obj_name': obj_name})
    return cursor.fetchone()['comment']


def set_comment(cursor, comment, obj_type, obj_name, check_mode=True, executed_queries=None):
    """Get DB object's comment.

    Args:
        cursor (Psycopg cursor) -- Database cursor object.
        comment(str) -- Comment to set on object.
        obj_name (str) -- DB object name to set comment on.
        obj_type (str) -- Object type.
        executed_statements (list) -- List of executed state-modifying statements.
    """
    query = 'COMMENT ON %s "%s" IS ' % (obj_type.upper(), obj_name)

    if not check_mode:
        cursor.execute(query + '%(comment)s', {'comment': comment})

    if executed_queries is not None:
        executed_queries.append(cursor.mogrify(query + '%(comment)s', {'comment': comment}))

    return True
