SELECT ARRAY[1.5]::numeric[] AS numerics,
       'a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11'::uuid AS uuid,
       '\x00ff'::bytea AS bytes,
       '[1,5)'::int4range AS int_range;
