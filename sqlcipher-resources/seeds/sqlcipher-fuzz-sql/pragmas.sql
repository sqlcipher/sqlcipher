PRAGMA key = 'test';
PRAGMA kdf_iter=1;
PRAGMA cipher_page_size=1024;
PRAGMA cipher_use_hmac=OFF;
CREATE TABLE t1(a INTEGER PRIMARY KEY AUTOINCREMENT, b, c);
INSERT INTO t1 VALUES(1, 'a', x'012345678');
INSERT INTO t1 VALUES(2, 'b', randomblob(64));
SELECT * FROM t1;
