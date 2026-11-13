#!/bin/bash -eu

# see https://raw.githubusercontent.com/google/oss-fuzz/master/projects/sqlite3/build.sh for upstream
# sqlite settings that should be reproduced here directly (and then expanded upon)

mkdir bld
cd bld

export ASAN_OPTIONS=detect_leaks=0

# Limit max length of data blobs and sql queries to prevent irrelevant OOMs.
# Also limit max memory page count to avoid creating large databases.
# note: inherited from sqlite3 ossfuzz harness
export CFLAGS="$CFLAGS -DSQLITE_MAX_LENGTH=128000000 \
  -DSQLITE_MAX_SQL_LENGTH=128000000 \
  -DSQLITE_MAX_MEMORY=25000000 \
  -DSQLITE_PRINTF_PRECISION_LIMIT=1048576 \
  -DSQLITE_DEBUG=1 \
  -DSQLITE_MAX_PAGE_COUNT=16384"             

## SQLCipher settings
# important:
# - SQLCIPHER_OMIT_LOG to eliminate very verboase warn and error level logging
# - SQLCIPHER_FUZZ to limit number of kdf iterations the fuzzer can set.
# - SQLCIPHER_OMIT_MALLOC omit private heap so asan has a better chance of catching errors
export CFLAGS="$CFLAGS -DSQLITE_HAS_CODEC \
  -DSQLITE_EXTRA_INIT_MUTEXED=sqlcipher_extra_init -DSQLITE_EXTRA_INIT=sqlcipher_extra_init -DSQLITE_EXTRA_SHUTDOWN=sqlcipher_extra_shutdown \
  -DSQLITE_DIRECT_OVERFLOW_READ=0 -DSQLITE_USE_URI -DSQLCIPHER_CRYPTO_OPENSSL \
  -DSQLCIPHER_TEST -DSQLCIPHER_OMIT_LOG -DSQLCIPHER_FUZZ -DSQLCIPHER_OMIT_MALLOC \
  -I$SRC/openssl/include"

../configure --disable-amalgamation --enable-debug --enable-fts5 --enable-load-extension --with-tempstore=yes CFLAGS="$CFLAGS" LDFLAGS="$SRC/openssl/libcrypto.a"
make clean
make

# build and seed sqlcipher-fuzz-sql tests
$CC $CFLAGS -I. -c \
    $SRC/sqlcipher/test/sqlcipher-fuzz-sql.c -o $SRC/sqlcipher/test/sqlcipher-fuzz-sql.o

$CXX $CXXFLAGS \
    $SRC/sqlcipher/test/sqlcipher-fuzz-sql.o -o $OUT/sqlcipher-fuzz-sql \
    $LIB_FUZZING_ENGINE ./libsqlite3.a $SRC/openssl/libcrypto.a -lz -ldl -lpthread

SEEDS=sqlcipher-fuzz-sql_seed_corpus
zip -j $OUT/$SEEDS.zip $SRC/sqlcipher/sqlcipher-resources/seeds/sqlcipher-fuzz-sql/*.sql 

# build and seed sqlcipher-fuzz-file tests
$CC $CFLAGS -I. -c \
    $SRC/sqlcipher/test/sqlcipher-fuzz-file.c -o $SRC/sqlcipher/test/sqlcipher-fuzz-file.o

$CXX $CXXFLAGS \
    $SRC/sqlcipher/test/sqlcipher-fuzz-file.o -o $OUT/sqlcipher-fuzz-file \
    $LIB_FUZZING_ENGINE ./libsqlite3.a $SRC/openssl/libcrypto.a -lz -ldl -lpthread

SEEDS=sqlcipher-fuzz-file_seed_corpus
mkdir -p $SEEDS

./sqlite3 $SEEDS/seed_full.db \
  "PRAGMA key = \"x'0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef01010101010101010101010101010101'\"; 
   CREATE TABLE t1(a INTEGER PRIMARY KEY, b, c);
   INSERT INTO t1 VALUES(1,'a',randomblob(4096));
   INSERT INTO t1 VALUES(2,'b',randomblob(4096));"

head -c 8191 $SEEDS/seed_full.db > $SEEDS/seed_trunc.db

zip -j $OUT/$SEEDS.zip $SEEDS/*.db
rm -rf $SEEDS

cp $SRC/*.dict $OUT/

