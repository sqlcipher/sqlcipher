/* 
** SQLCipher
** http://zetetic.net
** 
** Copyright (c) 2008-2026, ZETETIC LLC
** All rights reserved.
** 
** Redistribution and use in source and binary forms, with or without
** modification, are permitted provided that the following conditions are met:
**     * Redistributions of source code must retain the above copyright
**       notice, this list of conditions and the following disclaimer.
**     * Redistributions in binary form must reproduce the above copyright
**       notice, this list of conditions and the following disclaimer in the
**       documentation and/or other materials provided with the distribution.
**     * Neither the name of the ZETETIC LLC nor the
**       names of its contributors may be used to endorse or promote products
**       derived from this software without specific prior written permission.
** 
** THIS SOFTWARE IS PROVIDED BY ZETETIC LLC ''AS IS'' AND ANY
** EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
** WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
** DISCLAIMED. IN NO EVENT SHALL ZETETIC LLC BE LIABLE FOR ANY
** DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
** (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
** LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
** ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
** (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
** SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
**  
*/
/* BEGIN SQLCIPHER */
#if !defined(OMIT_SQLCIPHER)
#include <string.h>
#include <unistd.h>
#include <stdint.h>
#include <stdlib.h>
#include "sqlite3.h"

#ifdef SQLCIPHER_FUZZ
extern void sqlcipher_reset_defaults(void);
#endif

/* prevent pragmas (vdbe_*, parser_trace) enabling per-statement
 * logging, same as in ossfuzz.c */
static int block_debug_pragmas(
  void *Notused,
  int eCode,
  const char *zArg1,
  const char *zArg2,
  const char *zArg3,
  const char *zArg4
){
  if( eCode==SQLITE_PRAGMA
   && (sqlite3_strnicmp("vdbe_", zArg1, 5)==0
        || sqlite3_stricmp("parser_trace", zArg1)==0)
  ){
    return SQLITE_DENY;
  }
  return SQLITE_OK;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  char path[] = "/tmp/sqlcipher-sql-XXXXXX";
  int fd;
  sqlite3 *db = NULL;
  char *zSql = NULL;

  if( size < 1 ) return 0;
#ifdef SQLCIPHER_FUZZ
  /* reset state from the previous input so each run is clean */
  sqlcipher_reset_defaults();
#endif

  if( (fd = mkstemp(path)) < 0 ) return 0;
  close(fd);

  if( sqlite3_open(path, &db) != SQLITE_OK ) return 0;
  sqlite3_exec(db, "PRAGMA key = \"x'0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef01010101010101010101010101010101'\";", 0, 0, 0);  

  /* basic limits, mirrored from sqlite's ossfuzz.c */
  sqlite3_limit(db, SQLITE_LIMIT_VDBE_OP, 25000);
  sqlite3_limit(db, SQLITE_LIMIT_LENGTH, 50000);
  sqlite3_set_authorizer(db, block_debug_pragmas, 0);

  /* data is not guaranteed to be null terminated, so minated string, make a copy */
  if(!(zSql = sqlite3_mprintf("%.*s", (int)size, data))) return 0;
  sqlite3_exec(db, (const char*)zSql, 0, 0, 0);
  sqlite3_free(zSql);
  sqlite3_close(db);
  unlink(path);
  return 0;
}
#endif
/* END SQLCIPHER */
