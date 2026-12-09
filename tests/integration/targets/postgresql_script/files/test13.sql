CREATE TABLE test_last_result (id int);
INSERT INTO test_last_result (id) SELECT generate_series(1, 5);
SELECT id FROM test_last_result WHERE id < 3 ORDER BY id;
