CREATE TABLE t1(a INTEGER PRIMARY KEY AUTOINCREMENT, b, c);
INSERT INTO t1 VALUES(1, 'a', randomblob(64));
INSERT INTO t1 VALUES(2, 'b', randomblob(64));
INSERT INTO t1 VALUES(3, 'c', randomblob(64));
INSERT INTO t1 VALUES(4, 'd', randomblob(64));
VACUUM;
PRAGMA integrity_check;
SELECT * FROM sqlite_master;
