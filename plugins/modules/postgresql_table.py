#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2019, Andrew Klychkov (@Andersson007) <andrew.a.klychkov@gmail.com>
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r'''
---
module: postgresql_table
short_description: Create, drop, or modify a PostgreSQL table
description:
- Allows to create, drop, truncate a table, or change some table attributes.
options:
  table:
    description:
    - Table name.
    required: true
    aliases:
    - name
    type: str
  state:
    description:
    - The table state. I(state=absent) is mutually exclusive with I(tablespace), I(owner), I(unlogged),
      I(like), I(including), I(columns), I(truncate), and I(storage_params).
    type: str
    default: present
    choices: [ absent, present ]
  tablespace:
    description:
    - Set a tablespace for the table.
    type: str
  owner:
    description:
    - Set a table owner.
    type: str
  unlogged:
    description:
    - Create an unlogged table.
    - If the table already exists and I(unlogged) is set explicitly, the table
      is changed with C(ALTER TABLE ... SET UNLOGGED) or C(ALTER TABLE ... SET LOGGED)
      when its current persistence differs.
    - If not set, a new table is created as a regular (logged) table
      and the persistence of an existing table is left unchanged.
    type: bool
  like:
    description:
    - Create a table like another table (with similar DDL).
      Mutually exclusive with I(columns) and I(truncate).
    type: str
  including:
    description:
    - Keywords that are used with like parameter, may be DEFAULTS, CONSTRAINTS, INDEXES, STORAGE, COMMENTS or ALL.
      Needs I(like) specified. Mutually exclusive with I(columns) and I(truncate).
    type: str
  columns:
    description:
    - Columns that are needed.
    type: list
    elements: str
  partition_by:
    description:
    - Create a partitioned parent table using range partitioning on PostgreSQL 10 or later.
    - Supply I(table) as C(schema.table) without SQL quoting.
    - Requires I(partition_on). Incompatible with I(state=absent), I(truncate=true), I(like),
      I(storage_params), and I(unlogged=true).
    - An existing table must already use the requested strategy and ordered key columns.
      The module does not convert tables, change partition keys, or create child partitions.
    type: str
    choices: [ range ]
    version_added: '5.2.0'
  partition_on:
    description:
    - Ordered list of partition key column names. Requires I(partition_by).
    - Supply literal names of at most 63 UTF-8 bytes with exact case, without SQL quoting, expressions or sort options.
    type: list
    elements: str
    version_added: '5.2.0'
  truncate:
    description:
    - Truncate a table. Mutually exclusive with I(tablespace), I(owner), I(unlogged),
      I(like), I(including), I(columns), and I(storage_params).
    type: bool
    default: false
  storage_params:
    description:
    - Storage parameters like fillfactor, autovacuum_vacuum_treshold, etc.
      Mutually exclusive with I(truncate).
    type: list
    elements: str
  login_db:
    description:
    - Name of database to connect and where the table will be created.
    type: str
    default: ''
  session_role:
    description:
    - Switch to session_role after connecting.
      The specified session_role must be a role that the current login_user is a member of.
    - Permissions checking for SQL commands is carried out as though
      the session_role were the one that had logged in originally.
    type: str
  cascade:
    description:
    - Automatically drop objects that depend on the table (such as views).
      Used with I(state=absent) only.
    type: bool
    default: false
  trust_input:
    description:
    - If C(false), check whether values of parameters are potentially dangerous.
    - It makes sense to use C(false) only when SQL injections are possible.
    type: bool
    default: true
    version_added: '0.2.0'

notes:
- If you do not pass db parameter, tables will be created in the database
  named postgres.
- PostgreSQL allows to create columnless table, so columns param is optional.
- Unlogged tables are available from PostgreSQL server version 9.1.
- Changing the persistence of an existing table (I(unlogged)) requires PostgreSQL server version 9.5 or later.
- If the table already exists and columns are specified they will be ignored.
  Columns can not be altered on an existing table.

attributes:
  check_mode:
    support: full
  idempotent:
    support: partial
    details:
      - The module is not idempotent when O(truncate=true) — it always executes
        C(TRUNCATE TABLE) and reports changed=true always creating
        a new table with the same schema and dropping the old table.

seealso:
- module: community.postgresql.postgresql_sequence
- module: community.postgresql.postgresql_idx
- module: community.postgresql.postgresql_info
- module: community.postgresql.postgresql_tablespace
- module: community.postgresql.postgresql_owner
- module: community.postgresql.postgresql_privs
- module: community.postgresql.postgresql_copy
- name: CREATE TABLE reference
  description: Complete reference of the CREATE TABLE command documentation.
  link: https://www.postgresql.org/docs/current/sql-createtable.html
- name: ALTER TABLE reference
  description: Complete reference of the ALTER TABLE  command documentation.
  link: https://www.postgresql.org/docs/current/sql-altertable.html
- name: DROP TABLE reference
  description: Complete reference of the DROP TABLE command documentation.
  link: https://www.postgresql.org/docs/current/sql-droptable.html
- name: PostgreSQL data types
  description: Complete reference of the PostgreSQL data types documentation.
  link: https://www.postgresql.org/docs/current/datatype.html
author:
- Andrei Klychkov (@Andersson007)
extends_documentation_fragment:
- community.postgresql.postgres
'''

EXAMPLES = r'''
- name: Create a range-partitioned parent for events
  community.postgresql.postgresql_table:
    name: public.events
    columns:
    - occurred_on date not null
    - payload text
    partition_by: range
    partition_on:
    - occurred_on

- name: Create tbl2 in the acme database with the DDL like tbl1 with testuser as an owner
  community.postgresql.postgresql_table:
    login_db: acme
    name: tbl2
    like: tbl1
    owner: testuser

- name: Create tbl2 in the acme database and tablespace ssd with the DDL like tbl1 including comments and indexes
  community.postgresql.postgresql_table:
    login_db: acme
    table: tbl2
    like: tbl1
    including: comments, indexes
    tablespace: ssd

- name: Create test_table with several columns in ssd tablespace with fillfactor=10 and autovacuum_analyze_threshold=1
  community.postgresql.postgresql_table:
    name: test_table
    columns:
    - id bigserial primary key
    - num bigint
    - stories text
    tablespace: ssd
    storage_params:
    - fillfactor=10
    - autovacuum_analyze_threshold=1

- name: Create an unlogged table in schema acme
  community.postgresql.postgresql_table:
    name: acme.useless_data
    columns: waste_id int
    unlogged: true

- name: Set owner to someuser
  community.postgresql.postgresql_table:
    name: foo
    owner: someuser

- name: Change tablespace of foo table to new_tablespace and set owner to new_user
  community.postgresql.postgresql_table:
    name: foo
    tablespace: new_tablespace
    owner: new_user

- name: Truncate table foo
  community.postgresql.postgresql_table:
    name: foo
    truncate: true

- name: Drop table foo from schema acme
  community.postgresql.postgresql_table:
    name: acme.foo
    state: absent

- name: Drop table bar cascade
  community.postgresql.postgresql_table:
    name: bar
    state: absent
    cascade: true

- name: Create table with composite primary key
  community.postgresql.postgresql_table:
    name: composite_pk_table
    columns:
    - id bigserial
    - num bigint
    - primary key (id, num)
'''

RETURN = r'''
table:
  description: Name of a table.
  returned: success
  type: str
  sample: 'foo'
state:
  description: Table state.
  returned: success
  type: str
  sample: 'present'
owner:
  description: Table owner.
  returned: success
  type: str
  sample: 'postgres'
tablespace:
  description: Tablespace.
  returned: success
  type: str
  sample: 'ssd_tablespace'
queries:
  description: List of executed queries.
  returned: success
  type: str
  sample: [ 'CREATE TABLE "test_table" (id bigint)' ]
storage_params:
  description: Storage parameters.
  returned: success
  type: list
  sample: [ "fillfactor=100", "autovacuum_analyze_threshold=1" ]
'''

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.community.postgresql.plugins.module_utils.database import (
    check_input,
    pg_quote_identifier,
    pg_quote_name,
)
from ansible_collections.community.postgresql.plugins.module_utils.postgres import (
    connect_to_db,
    ensure_required_libs,
    exec_sql,
    get_conn_params,
    get_server_version,
    pg_cursor_args,
    postgres_common_argument_spec,
)

# ===========================================
# PostgreSQL module specific support methods.
#


class Table(object):
    def __init__(self, name, module, cursor, partition_on=None):
        self.partition_on = partition_on
        self.name = name
        self.module = module
        self.cursor = cursor
        self.info = {
            'owner': '',
            'tblspace': '',
            'storage_params': [],
            'unlogged': False,
        }
        self.exists = False
        self.__exists_in_db()
        self.executed_queries = []

    def get_info(self):
        """Getter to refresh and get table info"""
        self.__exists_in_db()

    def __exists_in_db(self):
        """Check table exists and refresh info"""
        if "." in self.name:
            schema = self.name.split('.')[-2]
            tblname = self.name.split('.')[-1]
        else:
            schema = 'public'
            tblname = self.name

        query = ("SELECT c.oid, t.tableowner, t.tablespace, c.reloptions, c.relpersistence "
                 "FROM pg_tables AS t "
                 "INNER JOIN pg_class AS c ON  c.relname = t.tablename "
                 "INNER JOIN pg_namespace AS n ON t.schemaname = n.nspname AND c.relnamespace = n.oid "
                 "WHERE t.tablename = %(tblname)s "
                 "AND n.nspname = %(schema)s")
        res = exec_sql(self, query, query_params={'tblname': tblname, 'schema': schema},
                       add_to_executed=False)
        if res:
            self.exists = True
            self.oid = res[0]["oid"]
            self.info = dict(
                owner=res[0]["tableowner"],
                tblspace=res[0]["tablespace"] if res[0]["tablespace"] else '',
                storage_params=res[0]["reloptions"] if res[0]["reloptions"] else [],
                unlogged=res[0]["relpersistence"] == 'u',
            )

            return True
        else:
            self.exists = False
            return False

    def check_range_key(self):
        query = ("SELECT a.attname FROM pg_catalog.pg_partitioned_table AS p "
                 "CROSS JOIN pg_catalog.unnest(p.partattrs) WITH ORDINALITY AS k(attnum, pos) "
                 "LEFT JOIN pg_catalog.pg_attribute AS a "
                 "ON a.attrelid = p.partrelid AND a.attnum = k.attnum "
                 "WHERE p.partrelid = %s AND p.partstrat = 'r' ORDER BY k.pos")
        rows = exec_sql(self, query, query_params=(self.oid,), add_to_executed=False)
        if [row['attname'] for row in rows] != self.partition_on:
            self.module.fail_json(msg="%s is not RANGE partitioned on the requested columns in the specified order" % self.name)

    def create(self, columns='', params='', tblspace='',
               unlogged=None, owner=''):
        """
        Create table.
        If table exists, check passed args (params, tblspace, owner, unlogged) and,
        if they're different from current, change them.
        Arguments:
        params - storage params (passed by "WITH (...)" in SQL),
            comma separated.
        tblspace - tablespace.
        owner - table owner.
        unlogged - create unlogged table. If the table exists and the value
            is not None, change the table persistence when it differs.
        columns - column string (comma separated).
        """
        name = pg_quote_identifier(self.name, 'table')

        changed = False

        if self.exists:
            if self.partition_on:
                self.check_range_key()

            current_tblspace = self.info['tblspace']
            if current_tblspace is None or (self.partition_on and not current_tblspace):
                current_tblspace = 'pg_default'
            if tblspace and current_tblspace != tblspace:
                self.set_tblspace(tblspace)
                changed = True

            if owner and self.info['owner'] != owner:
                self.set_owner(owner)
                changed = True

            if params:
                param_list = [p.strip(' ') for p in params.split(',')]

                new_param = False
                for p in param_list:
                    if p not in self.info['storage_params']:
                        new_param = True

                if new_param:
                    self.set_stor_params(params)
                    changed = True

            if unlogged is not None and self.info['unlogged'] != unlogged:
                self.set_unlogged(unlogged)
                changed = True

            if changed:
                return True
            return False

        query = "CREATE"
        if unlogged:
            query += " UNLOGGED TABLE %s" % name
        else:
            query += " TABLE %s" % name

        if columns:
            query += " (%s)" % columns
        else:
            query += " ()"

        if self.partition_on:
            query += " PARTITION BY RANGE (%s)" % ', '.join(pg_quote_name(key) for key in self.partition_on)

        if params:
            query += " WITH (%s)" % params

        if tblspace and not (self.partition_on and tblspace == 'pg_default'):
            query += ' TABLESPACE %s' % pg_quote_name(tblspace)

        if exec_sql(self, query, return_bool=True):
            changed = True

        if owner:
            changed = self.set_owner(owner)

        return changed

    def create_like(self, src_table, including='', tblspace='',
                    unlogged=False, params='', owner=''):
        """
        Create table like another table (with similar DDL).
        Arguments:
        src_table - source table.
        including - corresponds to optional INCLUDING expression
            in CREATE TABLE ... LIKE statement.
        params - storage params (passed by "WITH (...)" in SQL),
            comma separated.
        tblspace - tablespace.
        owner - table owner.
        unlogged - create unlogged table.
        """
        changed = False

        name = pg_quote_identifier(self.name, 'table')

        query = "CREATE"
        if unlogged:
            query += " UNLOGGED TABLE %s" % name
        else:
            query += " TABLE %s" % name

        query += " (LIKE %s" % pg_quote_identifier(src_table, 'table')

        if including:
            including = including.split(',')
            for i in including:
                query += " INCLUDING %s" % i

        query += ')'

        if params:
            query += " WITH (%s)" % params

        if tblspace:
            query += ' TABLESPACE %s' % pg_quote_name(tblspace)

        if exec_sql(self, query, return_bool=True):
            changed = True

        if owner:
            changed = self.set_owner(owner)

        return changed

    def truncate(self):
        query = "TRUNCATE TABLE %s" % pg_quote_identifier(self.name, 'table')
        return exec_sql(self, query, return_bool=True)

    def set_owner(self, username):
        query = 'ALTER TABLE %s OWNER TO %s' % (pg_quote_identifier(self.name, 'table'),
                                                pg_quote_name(username))
        return exec_sql(self, query, return_bool=True)

    def drop(self, cascade=False):
        if not self.exists:
            return False

        query = "DROP TABLE %s" % pg_quote_identifier(self.name, 'table')
        if cascade:
            query += " CASCADE"
        return exec_sql(self, query, return_bool=True)

    def set_tblspace(self, tblspace):
        query = 'ALTER TABLE %s SET TABLESPACE %s' % (pg_quote_identifier(self.name, 'table'),
                                                      pg_quote_name(tblspace))
        return exec_sql(self, query, return_bool=True)

    def set_unlogged(self, unlogged):
        query = 'ALTER TABLE %s SET %s' % (pg_quote_identifier(self.name, 'table'),
                                           'UNLOGGED' if unlogged else 'LOGGED')
        return exec_sql(self, query, return_bool=True)

    def set_stor_params(self, params):
        query = "ALTER TABLE %s SET (%s)" % (pg_quote_identifier(self.name, 'table'), params)
        return exec_sql(self, query, return_bool=True)


# ===========================================
# Module execution.
#


def main():
    argument_spec = postgres_common_argument_spec()
    argument_spec.update(
        table=dict(type='str', required=True, aliases=['name']),
        state=dict(type='str', default='present', choices=['absent', 'present']),
        login_db=dict(type='str', default=''),
        tablespace=dict(type='str'),
        owner=dict(type='str'),
        unlogged=dict(type='bool'),
        like=dict(type='str'),
        including=dict(type='str'),
        truncate=dict(type='bool', default=False),
        columns=dict(type='list', elements='str'),
        partition_by=dict(type='str', choices=['range']),
        partition_on=dict(type='list', elements='str'),
        storage_params=dict(type='list', elements='str'),
        session_role=dict(type='str'),
        cascade=dict(type='bool', default=False),
        trust_input=dict(type='bool', default=True),
    )
    module = AnsibleModule(
        argument_spec=argument_spec,
        supports_check_mode=True,
        required_together=[('partition_by', 'partition_on')],
    )

    table = module.params['table']
    state = module.params['state']
    tablespace = module.params['tablespace']
    owner = module.params['owner']
    unlogged = module.params['unlogged']
    like = module.params['like']
    including = module.params['including']
    storage_params = module.params['storage_params']
    truncate = module.params['truncate']
    columns = module.params['columns']
    cascade = module.params['cascade']
    session_role = module.params['session_role']
    trust_input = module.params['trust_input']

    partition_on = module.params['partition_on']
    if module.params['partition_by']:
        if not partition_on or any(not key.strip() or '\x00' in key for key in partition_on):
            module.fail_json(msg="partition_on requires non-empty column names")
        if any(len(key.encode('utf-8')) > 63 for key in partition_on):
            module.fail_json(msg="partition_on requires column names of at most 63 UTF-8 bytes")
        if len(set(partition_on)) != len(partition_on):
            module.fail_json(msg="partition_on requires distinct column names")
        if state == 'absent' or truncate or like or storage_params or unlogged:
            module.fail_json(msg="partition_by is incompatible with state=absent, truncate=true, like, storage_params or unlogged=true")
        if table.count('.') != 1 or not all(table.split('.')) or '"' in table:
            module.fail_json(msg="partition_by requires a schema-qualified table name without SQL quoting")

    if not trust_input:
        # Check input for potentially dangerous elements:
        check_input(module, table, tablespace, owner, like, including,
                    storage_params, columns, session_role)

    if state == 'present' and cascade:
        module.warn("cascade=true is ignored when state=present")

    # Check mutual exclusive parameters:
    if state == 'absent' and (truncate or columns or tablespace or like or storage_params or unlogged is not None or owner or including):
        module.fail_json(msg="%s: state=absent is mutually exclusive with: "
                             "truncate, columns, tablespace, "
                             "including, like, storage_params, unlogged, owner" % table)

    if truncate and (columns or like or unlogged is not None or storage_params or owner or tablespace or including):
        module.fail_json(msg="%s: truncate is mutually exclusive with: "
                             "columns, like, unlogged, including, "
                             "storage_params, owner, tablespace" % table)

    if like and columns:
        module.fail_json(msg="%s: like and columns params are mutually exclusive" % table)
    if including and not like:
        module.fail_json(msg="%s: including param needs like param specified" % table)

    # Ensure psycopg libraries are available before connecting to DB:
    ensure_required_libs(module)
    conn_params = get_conn_params(module, module.params)
    db_connection, dummy = connect_to_db(module, conn_params, autocommit=False)
    if partition_on and get_server_version(db_connection) < 100000:
        module.fail_json(msg="partition_by requires PostgreSQL 10 or later")
    cursor = db_connection.cursor(**pg_cursor_args)

    if storage_params:
        storage_params = ','.join(storage_params)

    if columns:
        columns = ','.join(columns)

    ##############
    # Do main job:
    table_obj = Table(table, module, cursor, partition_on)

    # Set default returned values:
    changed = False
    kw = {}
    kw['table'] = table
    kw['state'] = ''
    if table_obj.exists:
        kw = dict(
            table=table,
            state='present',
            owner=table_obj.info['owner'],
            tablespace=table_obj.info['tblspace'],
            storage_params=table_obj.info['storage_params'],
        )

    if state == 'absent':
        changed = table_obj.drop(cascade=cascade)

    elif truncate:
        changed = table_obj.truncate()

    elif state == 'present' and not like:
        changed = table_obj.create(columns, storage_params,
                                   tablespace, unlogged, owner)

    elif state == 'present' and like:
        changed = table_obj.create_like(like, including, tablespace,
                                        unlogged, storage_params)

    if changed:
        if module.check_mode:
            db_connection.rollback()
        else:
            db_connection.commit()

        # Refresh table info for RETURN.
        table_obj.get_info()
        db_connection.commit()
        if table_obj.exists:
            kw = dict(
                table=table,
                state='present',
                owner=table_obj.info['owner'],
                tablespace=table_obj.info['tblspace'],
                storage_params=table_obj.info['storage_params'],
            )
        else:
            # We just change the table state here
            # to keep other information about the dropped table:
            kw['state'] = 'absent'

    kw['queries'] = table_obj.executed_queries
    kw['changed'] = changed
    db_connection.close()
    module.exit_json(**kw)


if __name__ == '__main__':
    main()
