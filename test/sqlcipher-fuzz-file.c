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

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  char path[] = "/tmp/sqlcipher-file-XXXXXX";
  int fd;
  sqlite3 *db = NULL;

  if( size < 100 ) return 0; /* skip file inputs smaller that the SQLite header size */

  if( (fd = mkstemp(path)) < 0 ) return 0;
  write(fd, data, size);
  close(fd);

  if( sqlite3_open(path, &db) != SQLITE_OK ) return 0;
  sqlite3_exec(db,
    "PRAGMA key = \"x'0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef01010101010101010101010101010101'\";" 
      "PRAGMA integrity_check;"
      "SELECT count(*) FROM sqlite_master;",
    0, 0, 0
  );
  sqlite3_close(db);
  unlink(path);
  return 0;
}
#endif
/* END SQLCIPHER */
