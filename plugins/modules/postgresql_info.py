#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2019, Andrew Klychkov (@Andersson007) <andrew.a.klychkov@gmail.com>
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r'''
---
module: postgresql_info
short_description: Gather information about PostgreSQL servers
description:
- Gathers information about PostgreSQL servers.
options:
  filter:
    description:
    - Limit the collected information by comma separated string or YAML list.
    - Allowable values are C(version),
      C(databases), C(in_recovery), C(settings), C(tablespaces), C(roles),
      C(replications), C(repl_slots).
    - By default, collects all subsets.
    - You can use shell-style (fnmatch) wildcard to pass groups of values (see Examples).
    - You can use '!' before value (for example, C(!settings)) to exclude it from the information.
    - If you pass including and excluding values to the filter, for example, I(filter=!settings,ver),
      the excluding values will be ignored.
    - Whitespace around values and empty values are ignored, so I(filter=ver*, rol*) collects
      both C(version) and C(roles). A filter with only blank or empty values collects every
      subset, as when I(filter) is omitted.
    type: list
    elements: str
  login_db:
    description:
    - Name of database to connect.
    type: str
  session_role:
    description:
    - Switch to session_role after connecting. The specified session_role must
      be a role that the current login_user is a member of.
    - Permissions checking for SQL commands is carried out as though
      the session_role were the one that had logged in originally.
    type: str
  trust_input:
    description:
    - If C(false), check whether a value of I(session_role) is potentially dangerous.
    - It makes sense to use C(false) only when SQL injections via I(session_role) are possible.
    type: bool
    default: true
    version_added: '0.2.0'

attributes:
  check_mode:
    support: full
  idempotent:
    support: full

seealso:
- module: community.postgresql.postgresql_ping

author:
- Andrew Klychkov (@Andersson007)

extends_documentation_fragment:
- community.postgresql.postgres
'''

EXAMPLES = r'''
# Display info from postgres hosts.
# ansible postgres -m postgresql_info

# Display only databases and roles info from all hosts using shell-style wildcards:
# ansible all -m postgresql_info -a 'filter=dat*,rol*'

# Display only replications and repl_slots info from standby hosts using shell-style wildcards:
# ansible standby -m postgresql_info -a 'filter=repl*'

# Display all info from databases hosts except settings:
# ansible databases -m postgresql_info -a 'filter=!settings'

# Extensions are part of the information about each database
- name: Collect PostgreSQL version and databases info, extensions included
  become: true
  become_user: postgres
  community.postgresql.postgresql_info:
    filter: ver*,dat*

- name: Collect all info except settings and roles
  become: true
  become_user: postgres
  community.postgresql.postgresql_info:
    filter: "!settings,!roles"

# On FreeBSD with PostgreSQL 9.5 version and lower use pgsql user to become
# and pass "postgres" as a database to connect to
- name: Collect tablespaces and repl_slots info
  become: true
  become_user: pgsql
  community.postgresql.postgresql_info:
    login_db: postgres
    filter:
    - tablesp*
    - repl_sl*

- name: Collect all info except databases
  become: true
  become_user: postgres
  community.postgresql.postgresql_info:
    filter:
    - "!databases"
'''

RETURN = r'''
version:
  description: Database server version.
  returned: success
  type: dict
in_recovery:
  description: Indicates if the service is in recovery mode or not.
  returned: success
  type: bool
  sample: false
databases:
  description:
  - Information about databases.
  - In the subscriptions of each database, the values of C(password), C(sslpassword) and
    C(oauth_client_secret) in the C(subconninfo) connection string are masked as C(********).
  returned: success
  type: dict
repl_slots:
  description:
  - Information about replication slots, by slot name.
  - Empty when there are no replication slots, or when I(filter) excludes this subset.
  returned: success
  type: dict
replications:
  description:
  - Information about the current replications by process PIDs.
  - Empty when there are no replication connections, or when I(filter) excludes this subset.
  returned: success
  type: dict
tablespaces:
  description:
  - Information about tablespaces.
  returned: success
  type: dict
roles:
  description:
  - Information about roles.
  returned: success
  type: dict
pending_restart_settings:
  description:
  - List of changed settings that will take effect upon restart.
  returned: success
  type: list
settings:
  description:
  - Information about run-time server parameters.
  - The values of C(password), C(sslpassword) and C(oauth_client_secret) in the
    C(primary_conninfo) connection string are masked as C(********).
  returned: success
  type: dict
'''

import re
from fnmatch import fnmatch

from ansible.module_utils.six.moves.urllib.parse import unquote
from ansible.module_utils.common.text.converters import to_native
from ansible.module_utils.basic import AnsibleModule
from ansible_collections.community.postgresql.plugins.module_utils.database import (
    check_input,
    pg_quote_name,
)
from ansible_collections.community.postgresql.plugins.module_utils.postgres import (
    connect_to_db,
    ensure_required_libs,
    get_conn_params,
    get_server_version,
    pg_cursor_args,
    postgres_common_argument_spec,
)

# ===========================================
# PostgreSQL module specific support methods.
#


def get_subsets_to_collect(subsets, filter_items):
    """Return the names of the subsets to collect, in the order of subsets.

    Each filter item is a shell-style pattern; an item starting with '!' excludes
    the subsets that the rest of the item matches. Whitespace around an item is
    ignored, as are empty items, so a string such as 'ver*, rol*' or 'version,'
    selects what it names. Including patterns take precedence: when there is at
    least one, the excluding ones are ignored. Without any pattern, as with no
    filter or a filter of blank items only, every subset is collected.

    Args:
        subsets (iterable) -- names of the available subsets.
        filter_items (list or None) -- items of the filter option.
    """
    patterns = [item.strip() for item in filter_items or [] if item.strip()]
    include = [p for p in patterns if not p.startswith('!')]
    exclude = [p.lstrip('!') for p in patterns if p.startswith('!')]

    if include:
        return [s for s in subsets if any(fnmatch(s, p) for p in include)]

    return [s for s in subsets if not any(fnmatch(s, p) for p in exclude)]


class PgDbConn(object):
    """Auxiliary class for working with PostgreSQL connection objects.

    Arguments:
        module (AnsibleModule): Object of AnsibleModule class that
            contains connection parameters.
    """

    def __init__(self, module):
        self.module = module
        self.db_conn = None
        self.cursor = None

    def connect(self, fail_on_conn=True, dbname=None):
        """Connect to a PostgreSQL database and return a cursor object.

        Note: connection parameters are passed by self.module object.

        Kwargs:
            fail_on_conn (bool) -- fail if the connection fails (default True);
                otherwise warn and return None.
            dbname (str) -- database to connect to; it takes precedence over the
                module parameters, connect_params included (default None).
        """
        # Ensure psycopg libraries are available before connecting to DB:
        ensure_required_libs(self.module)
        conn_params = get_conn_params(self.module, self.module.params,
                                      warn_db_default=False, dbname=dbname)
        self.db_conn, dummy = connect_to_db(self.module, conn_params, fail_on_conn=fail_on_conn)
        if self.db_conn is None:
            # only happens if fail_on_conn is False and there actually was an issue connecting to the DB
            return None
        return self.db_conn.cursor(**pg_cursor_args)

    def reconnect(self, dbname):
        """Reconnect to another database and return a PostgreSQL cursor object.

        Arguments:
            dbname (string): Database name to connect to.
        """
        if self.db_conn is not None:
            self.db_conn.close()

        return self.connect(fail_on_conn=False, dbname=dbname)


class PgClusterInfo(object):
    """Class for collection information about a PostgreSQL instance.

    Arguments:
        module (AnsibleModule): Object of AnsibleModule class.
        db_conn_obj (psycopg.connect): PostgreSQL connection object.
    """

    def __init__(self, module, db_conn_obj):
        self.module = module
        self.db_obj = db_conn_obj
        self.cursor = db_conn_obj.connect()
        self.default_db = self.__get_current_db()
        self.pg_info = {
            "version": {},
            "in_recovery": None,
            "tablespaces": {},
            "databases": {},
            "replications": {},
            "repl_slots": {},
            "settings": {},
            "roles": {},
            "pending_restart_settings": [],
        }

    def collect(self, val_list=False):
        """Collect information based on 'filter' option."""
        subset_map = {
            "version": self.get_pg_version,
            "in_recovery": self.get_recovery_state,
            "tablespaces": self.get_tablespaces,
            "databases": self.get_db_info,
            "replications": self.get_repl_info,
            "repl_slots": self.get_rslot_info,
            "settings": self.get_settings,
            "roles": self.get_role_info,
        }

        for subset in get_subsets_to_collect(subset_map, val_list):
            subset_map[subset]()

        self.cursor.close()
        self.db_obj.db_conn.close()

        return self.pg_info

    def get_pub_info(self):
        """Get publication statistics."""
        query = ("SELECT p.*, r.rolname AS ownername "
                 "FROM pg_catalog.pg_publication AS p "
                 "JOIN pg_catalog.pg_roles AS r "
                 "ON p.pubowner = r.oid")

        result = self.__exec_sql(query)

        if result:
            result = [dict(row) for row in result]
        else:
            return {}

        publications = {}

        for elem in result:
            if not publications.get(elem['pubname']):
                publications[elem['pubname']] = {}

            for key, val in elem.items():
                if key != 'pubname':
                    publications[elem['pubname']][key] = val

        return publications

    def get_subscr_info(self):
        """Get subscription statistics."""
        columns_sub_table = ("SELECT column_name "
                             "FROM information_schema.columns "
                             "WHERE table_schema = 'pg_catalog' "
                             "AND table_name = 'pg_subscription'")
        columns_result = self.__exec_sql(columns_sub_table)
        columns = ", ".join(["s.%s" % column["column_name"] for column in columns_result])

        query = ("SELECT %s, r.rolname AS ownername, d.datname AS dbname "
                 "FROM pg_catalog.pg_subscription s "
                 "JOIN pg_catalog.pg_database d "
                 "ON s.subdbid = d.oid "
                 "JOIN pg_catalog.pg_roles AS r "
                 "ON s.subowner = r.oid" % columns)

        result = self.__exec_sql(query)

        if result:
            result = [dict(row) for row in result]
        else:
            return {}

        subscr_info = {}

        for elem in result:
            if not subscr_info.get(elem['dbname']):
                subscr_info[elem['dbname']] = {}

            if not subscr_info[elem['dbname']].get(elem['subname']):
                subscr_info[elem['dbname']][elem['subname']] = {}

                for key, val in elem.items():
                    if key == 'subconninfo' and val:
                        val = mask_conninfo_secrets(val)
                    if key not in ('subname', 'dbname'):
                        subscr_info[elem['dbname']][elem['subname']][key] = val

        return subscr_info

    def get_tablespaces(self):
        """Get information about tablespaces."""
        # Check spcoption exists:
        opt = self.__exec_sql("SELECT column_name "
                              "FROM information_schema.columns "
                              "WHERE table_name = 'pg_tablespace' "
                              "AND column_name = 'spcoptions'")

        if not opt:
            query = ("SELECT s.spcname, pg_catalog.pg_get_userbyid(s.spcowner) as rolname, s.spcacl::text "
                     "FROM pg_tablespace AS s ")
        else:
            query = ("SELECT s.spcname, pg_catalog.pg_get_userbyid(s.spcowner) as rolname, s.spcacl::text, s.spcoptions "
                     "FROM pg_tablespace AS s ")

        res = self.__exec_sql(query)
        ts_dict = {}
        for i in res:
            ts_name = i["spcname"]
            ts_info = dict(
                spcowner=i["rolname"],
                spcacl=i["spcacl"] if i["spcacl"] else '',
            )
            if opt:
                ts_info["spcoptions"] = i["spcoptions"] if i["spcoptions"] else []

            ts_dict[ts_name] = ts_info

        self.pg_info["tablespaces"] = ts_dict

    def get_ext_info(self):
        """Get information about existing extensions."""
        # Check that pg_extension exists:
        res = self.__exec_sql("SELECT EXISTS (SELECT 1 FROM "
                              "information_schema.tables "
                              "WHERE table_name = 'pg_extension')")
        if not res[0]["exists"]:
            return True

        query = ("SELECT e.extname, e.extversion, n.nspname, c.description "
                 "FROM pg_catalog.pg_extension AS e "
                 "LEFT JOIN pg_catalog.pg_namespace AS n "
                 "ON n.oid = e.extnamespace "
                 "LEFT JOIN pg_catalog.pg_description AS c "
                 "ON c.objoid = e.oid "
                 "AND c.classoid = 'pg_catalog.pg_extension'::pg_catalog.regclass")
        res = self.__exec_sql(query)
        ext_dict = {}
        for i in res:
            ext_ver_raw = i["extversion"]

            if re.search(r'^([0-9]+([\-]*[0-9]+)?\.)*[0-9]+([\-]*[0-9]+)?$', i["extversion"]) is None:
                ext_ver = [None, None]
            else:
                ext_ver = i["extversion"].split('.')
                if re.search(r'-', ext_ver[0]) is not None:
                    ext_ver = ext_ver[0].split('-')
                else:
                    try:
                        if re.search(r'-', ext_ver[1]) is not None:
                            ext_ver[1] = ext_ver[1].split('-')[0]
                    except IndexError:
                        ext_ver.append(None)

            ext_dict[i["extname"]] = dict(
                extversion=dict(
                    major=int(ext_ver[0]) if ext_ver[0] else None,
                    minor=int(ext_ver[1]) if ext_ver[1] else None,
                    raw=ext_ver_raw,
                ),
                nspname=i["nspname"],
                description=i["description"],
            )

        return ext_dict

    def get_role_info(self):
        """Get information about roles (in PgSQL groups and users are roles)."""
        query = ("SELECT r.rolname, r.rolsuper, r.rolcanlogin, "
                 "r.rolvaliduntil, "
                 "ARRAY(SELECT b.rolname "
                 "FROM pg_catalog.pg_auth_members AS m "
                 "JOIN pg_catalog.pg_roles AS b ON (m.roleid = b.oid) "
                 "WHERE m.member = r.oid) AS memberof "
                 "FROM pg_catalog.pg_roles AS r "
                 "WHERE r.rolname !~ '^pg_'")

        res = self.__exec_sql(query)
        rol_dict = {}
        for i in res:
            rol_dict[i["rolname"]] = dict(
                superuser=i["rolsuper"],
                canlogin=i["rolcanlogin"],
                valid_until=i["rolvaliduntil"] if i["rolvaliduntil"] else '',
                member_of=i["memberof"] if i["memberof"] else [],
            )

        self.pg_info["roles"] = rol_dict

    def get_rslot_info(self):
        """Get information about replication slots if exist."""
        # Check that pg_replication_slots exists:
        res = self.__exec_sql("SELECT EXISTS (SELECT 1 FROM "
                              "information_schema.tables "
                              "WHERE table_name = 'pg_replication_slots')")
        if not res[0]["exists"]:
            return True

        query = ("SELECT slot_name, plugin, slot_type, database, "
                 "active FROM pg_replication_slots")
        res = self.__exec_sql(query)

        # If there is no replication:
        if not res:
            return True

        rslot_dict = {}
        for i in res:
            rslot_dict[i["slot_name"]] = dict(
                plugin=i["plugin"],
                slot_type=i["slot_type"],
                database=i["database"],
                active=i["active"],
            )

        self.pg_info["repl_slots"] = rslot_dict

    def get_settings(self):
        """Get server settings."""
        # Check pending restart column exists:
        pend_rest_col_exists = self.__exec_sql("SELECT 1 FROM information_schema.columns "
                                               "WHERE table_name = 'pg_settings' "
                                               "AND column_name = 'pending_restart'")
        if not pend_rest_col_exists:
            query = ("SELECT name, setting, unit, context, vartype, "
                     "boot_val, min_val, max_val, sourcefile "
                     "FROM pg_settings")
        else:
            query = ("SELECT name, setting, unit, context, vartype, "
                     "boot_val, min_val, max_val, sourcefile, pending_restart "
                     "FROM pg_settings")

        res = self.__exec_sql(query)

        set_dict = {}
        for i in res:
            setting = i["setting"]
            unit = i["unit"] if i["unit"] else ''
            val_in_bytes = get_val_in_bytes(setting, unit)

            setting_name = i["name"]
            pretty_val = self.__get_pretty_val(setting_name)

            pending_restart = None
            if pend_rest_col_exists:
                pending_restart = i["pending_restart"]

            set_dict[setting_name] = dict(
                setting=setting,
                unit=unit,
                context=i["context"],
                vartype=i["vartype"],
                boot_val=i["boot_val"] if i["boot_val"] else '',
                min_val=i["min_val"] if i["min_val"] else '',
                max_val=i["max_val"] if i["max_val"] else '',
                sourcefile=i["sourcefile"] if i["sourcefile"] else '',
                pretty_val=pretty_val,
            )
            if val_in_bytes is not None:
                set_dict[setting_name]['val_in_bytes'] = val_in_bytes

            if pending_restart is not None:
                set_dict[setting_name]['pending_restart'] = pending_restart
                if pending_restart:
                    self.pg_info["pending_restart_settings"].append(setting_name)

            if setting_name in CONNINFO_SETTINGS:
                for key in ('setting', 'boot_val', 'pretty_val'):
                    set_dict[setting_name][key] = mask_conninfo_secrets(set_dict[setting_name][key])

        self.pg_info["settings"] = set_dict

    def get_repl_info(self):
        """Get information about replication if the server is a primary."""
        # Check that pg_replication_slots exists:
        res = self.__exec_sql("SELECT EXISTS (SELECT 1 FROM "
                              "information_schema.tables "
                              "WHERE table_name = 'pg_stat_replication')")
        if not res[0]["exists"]:
            return True

        query = ("SELECT r.pid, pg_catalog.pg_get_userbyid(r.usesysid) AS rolname, r.application_name, r.client_addr::text, "
                 "r.client_hostname, r.backend_start::text, r.state "
                 "FROM pg_stat_replication AS r ")
        res = self.__exec_sql(query)

        # If there is no replication:
        if not res:
            return True

        repl_dict = {}
        for i in res:
            repl_dict[str(i["pid"])] = dict(
                usename=i["rolname"],
                app_name=i["application_name"] if i["application_name"] else '',
                client_addr=i["client_addr"],
                client_hostname=i["client_hostname"] if i["client_hostname"] else '',
                backend_start=i["backend_start"],
                state=i["state"],
            )

        self.pg_info["replications"] = repl_dict

    def get_lang_info(self):
        """Get information about current supported languages."""
        query = ("SELECT l.lanname, pg_catalog.pg_get_userbyid(l.lanowner) AS rolname, l.lanacl::text "
                 "FROM pg_language AS l ")
        res = self.__exec_sql(query)
        lang_dict = {}
        for i in res:
            lang_dict[i["lanname"]] = dict(
                lanowner=i["rolname"],
                lanacl=i["lanacl"] if i["lanacl"] else '',
            )

        return lang_dict

    def get_namespaces(self):
        """Get information about namespaces."""
        query = ("SELECT n.nspname, pg_catalog.pg_get_userbyid(n.nspowner) AS rolname, n.nspacl::text "
                 "FROM pg_catalog.pg_namespace AS n ")
        res = self.__exec_sql(query)

        nsp_dict = {}
        for i in res:
            nsp_dict[i["nspname"]] = dict(
                nspowner=i["rolname"],
                nspacl=i["nspacl"] if i["nspacl"] else '',
            )

        return nsp_dict

    def get_pg_version(self):
        """Get major and minor PostgreSQL server version."""
        query = "SELECT current_setting('server_version_num')"
        srv_ver = self.__exec_sql(query)[0]["current_setting"]
        query = "SELECT version()"
        raw = self.__exec_sql(query)[0]["version"]

        major = int(srv_ver[0:2])
        minor = int(srv_ver[2:4])
        patch = int(srv_ver[4:6])

        if minor == 0:
            # PG 10+
            full = '.'.join([str(major), str(patch)])
        else:
            # PG < 10
            full = '.'.join([str(major), str(minor), str(patch)])

        self.pg_info["version"] = dict(
            major=major,
            minor=minor,
            patch=patch,
            full=full,
            raw=raw,
        )

        if minor == 0:
            self.pg_info["version"]["minor"] = patch
            self.pg_info["version"]["patch"] = None

    def get_recovery_state(self):
        """Get if the service is in recovery mode."""
        self.pg_info["in_recovery"] = self.__exec_sql("SELECT pg_is_in_recovery()")[0]["pg_is_in_recovery"]

    def get_db_info(self):
        """Get information about the current database."""
        # Following query returns:
        # Name, Owner, Encoding, Collate, Ctype, Access Priv, Size
        query = ("SELECT d.datname, "
                 "pg_catalog.pg_get_userbyid(d.datdba) AS username, "
                 "pg_catalog.pg_encoding_to_char(d.encoding) AS encoding, "
                 "d.datcollate, "
                 "d.datctype, "
                 "pg_catalog.array_to_string(d.datacl, E'\n') aclstring, "
                 "CASE WHEN pg_catalog.has_database_privilege(d.datname, 'CONNECT') "
                 "THEN pg_catalog.pg_database_size(d.datname)::text "
                 "ELSE 'No Access' END as dbsize, "
                 "t.spcname "
                 "FROM pg_catalog.pg_database AS d "
                 "JOIN pg_catalog.pg_tablespace t ON d.dattablespace = t.oid "
                 "WHERE d.datname != 'template0'")

        res = self.__exec_sql(query)

        db_dict = {}
        for i in res:
            db_dict[i["datname"]] = dict(
                owner=i["username"],
                encoding=i["encoding"],
                collate=i["datcollate"],
                ctype=i["datctype"],
                access_priv=i["aclstring"] if i["aclstring"] else '',
                size=i["dbsize"],
            )

        if get_server_version(self.cursor.connection) >= 100000:
            subscr_info = self.get_subscr_info()

        for datname in db_dict:
            self.cursor = self.db_obj.reconnect(datname)
            if self.cursor is None:
                # that means we don't have permission to access these database
                db_dict[datname]['namespaces'] = {}
                db_dict[datname]['extensions'] = {}
                db_dict[datname]['languages'] = {}
                db_dict[datname]['error'] = "Could not connect to the database."
                continue
            db_dict[datname]['namespaces'] = self.get_namespaces()
            db_dict[datname]['extensions'] = self.get_ext_info()
            db_dict[datname]['languages'] = self.get_lang_info()
            if get_server_version(self.cursor.connection) >= 100000:
                db_dict[datname]['publications'] = self.get_pub_info()
                db_dict[datname]['subscriptions'] = subscr_info.get(datname, {})

        self.pg_info["databases"] = db_dict
        # Reconnect to the default DB after gathering info in other DBs
        self.cursor = self.db_obj.reconnect(self.default_db)

    def __get_pretty_val(self, setting):
        """Get setting's value represented by SHOW command."""
        return self.__exec_sql('SHOW %s' % pg_quote_name(setting))[0][setting]

    def __exec_sql(self, query):
        """Execute SQL and return the result rows (an empty list if there are none)."""
        try:
            self.cursor.execute(query)
            return self.cursor.fetchall()
        except Exception as e:
            self.module.fail_json(msg="Cannot execute SQL '%s': %s" % (query, to_native(e)))
            self.cursor.close()
        return []

    def __get_current_db(self):
        """Get current DB"""
        # The context is to get the user's default database.
        # Should be executed right after logging in
        # https://github.com/ansible-collections/community.postgresql/issues/794
        return self.__exec_sql('SELECT current_database() AS db')[0]['db']


def get_val_in_bytes(setting, unit):
    """Return the value of a memory parameter in bytes, or None for other parameters.

    pg_settings shows the memory units B, kB and MB, and block sizes such as 8kB
    (BLCKSZ and XLOG_BLCKSZ, which depend on how the server was built).
    Negative values, which mean that a feature is disabled or unlimited, give 0.

    Args:
        setting (str) -- the parameter's value, as pg_settings.setting shows it.
        unit (str) -- the parameter's unit, as pg_settings.unit shows it, or ''.
    """
    match = re.match(r'^([0-9]*)(B|kB|MB)$', unit)
    if not match:
        return None

    multiplier = {'B': 1, 'kB': 1024, 'MB': 1024 * 1024}[match.group(2)]
    if match.group(1):
        multiplier *= int(match.group(1))

    return max(int(setting) * multiplier, 0)


# ===========================================
# Module execution.
#


SECRET_MASK = '********'

# libpq connection parameters that libpq itself treats as secrets (shown as
# "*" fields in PQconndefaults): password and sslpassword in every supported
# version, oauth_client_secret from PostgreSQL 18.
CONNINFO_SECRETS = ('password', 'sslpassword', 'oauth_client_secret')

# Server settings whose value is a libpq connection string.
CONNINFO_SETTINGS = ('primary_conninfo',)

# Whitespace as libpq's isspace() checks it: ASCII only.
CONNINFO_SPACES = ' \t\n\v\f\r'

CONNINFO_URI_PREFIXES = ('postgresql://', 'postgres://')


def mask_conninfo_secrets(conninfo):
    """Return a libpq connection string with the values of its secrets masked.

    The non-empty values of the parameters in CONNINFO_SECRETS become
    SECRET_MASK; the rest of the string is kept as it is. Both formats that
    libpq accepts are handled, read the way libpq reads them.

    Args:
        conninfo (str) -- connection string, such as pg_subscription.subconninfo.
    """
    if conninfo.startswith(CONNINFO_URI_PREFIXES):
        return mask_uri_secrets(conninfo)
    return mask_keyword_value_secrets(conninfo)


def mask_keyword_value_secrets(conninfo):
    """Mask the secrets of a keyword/value connection string.

    Follows conninfo_parse() of libpq: a keyword ends at '=' or at whitespace,
    whitespace may surround '=', and a value is either quoted with single
    quotes or ends at the first whitespace; inside a value a backslash escapes
    the next character. A quoted value may be followed by the next keyword
    with no whitespace in between, so a masked quoted value stays quoted.
    The string is read once, so the time is linear in its length. A string
    that libpq would reject is kept from the point where it stops making sense.

    Args:
        conninfo (str) -- keyword/value connection string.
    """
    parts = []
    pos = 0
    length = len(conninfo)

    while pos < length:
        if conninfo[pos] in CONNINFO_SPACES:
            parts.append(conninfo[pos])
            pos += 1
            continue

        keyword_start = pos
        while pos < length and conninfo[pos] != '=' and conninfo[pos] not in CONNINFO_SPACES:
            pos += 1
        keyword = conninfo[keyword_start:pos]

        while pos < length and conninfo[pos] in CONNINFO_SPACES:
            pos += 1
        if pos == length or conninfo[pos] != '=':
            parts.append(conninfo[keyword_start:])
            break
        pos += 1
        while pos < length and conninfo[pos] in CONNINFO_SPACES:
            pos += 1

        value_start = pos
        quoted = pos < length and conninfo[pos] == "'"
        if quoted:
            pos += 1
            while pos < length and conninfo[pos] != "'":
                pos += 2 if conninfo[pos] == '\\' else 1
            pos += 1
        else:
            while pos < length and conninfo[pos] not in CONNINFO_SPACES:
                pos += 2 if conninfo[pos] == '\\' else 1
        pos = min(pos, length)
        value = conninfo[value_start:pos]

        parts.append(conninfo[keyword_start:value_start])
        if keyword in CONNINFO_SECRETS and value not in ('', "''"):
            parts.append("'%s'" % SECRET_MASK if quoted else SECRET_MASK)
        else:
            parts.append(value)

    return ''.join(parts)


def mask_uri_secrets(conninfo):
    """Mask the secrets of a URI connection string.

    Follows conninfo_uri_parse_options() of libpq: the user information ends
    at the first '@' found before any '/', and its password follows the first
    ':'; the query parameters follow the first '?' after the user information,
    separated by '&', with percent-encoded keywords. The host and the path are
    kept as they are, even when they contain text such as '&password='.

    Args:
        conninfo (str) -- URI connection string.
    """
    prefix = [p for p in CONNINFO_URI_PREFIXES if conninfo.startswith(p)][0]
    rest = conninfo[len(prefix):]

    userinfo = ''
    userinfo_end = len(rest)
    for char in '@/':
        if char in rest:
            userinfo_end = min(userinfo_end, rest.index(char))
    if rest[userinfo_end:userinfo_end + 1] == '@':
        userinfo, rest = rest[:userinfo_end + 1], rest[userinfo_end + 1:]
        user, colon, password = userinfo[:-1].partition(':')
        if password:
            userinfo = user + colon + SECRET_MASK + '@'

    location, question_mark, query = rest.partition('?')
    if question_mark:
        params = []
        for param in query.split('&'):
            keyword, equal_sign, value = param.partition('=')
            if equal_sign and value and unquote(keyword) in CONNINFO_SECRETS:
                param = keyword + equal_sign + SECRET_MASK
            params.append(param)
        query = '&'.join(params)

    return prefix + userinfo + location + question_mark + query


def main():
    argument_spec = postgres_common_argument_spec()
    argument_spec.update(
        login_db=dict(type='str'),
        filter=dict(type='list', elements='str'),
        session_role=dict(type='str'),
        trust_input=dict(type='bool', default=True),
    )
    module = AnsibleModule(
        argument_spec=argument_spec,
        supports_check_mode=True,
    )

    filter_ = module.params['filter']

    if not module.params['trust_input']:
        # Check input for potentially dangerous elements:
        check_input(module, module.params['session_role'])

    db_conn_obj = PgDbConn(module)

    # Do job:
    pg_info = PgClusterInfo(module, db_conn_obj)

    module.exit_json(**pg_info.collect(filter_))


if __name__ == '__main__':
    main()
