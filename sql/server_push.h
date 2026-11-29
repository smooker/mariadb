#ifndef SQL_SERVER_PUSH_INCLUDED
#define SQL_SERVER_PUSH_INCLUDED
/*
  Server push: LISTEN / UNLISTEN / NOTIFY(channel, payload), delivered after commit as push packets on the
  listener's own connection. SCteam, mariadb-notify (docs/superpowers/specs/2026-11-28-server-push-design.md).

  The push packet (sent only to a client that negotiated MARIADB_CLIENT_SERVER_PUSH):
    0xFF, code 0xFFFE (2 bytes LE), kind (1 byte), notifier thread id (lenenc int),
    channel (lenenc string), payload (lenenc string); text in character_set_results.
*/

#include "my_global.h"
#include "my_pthread.h"
#include "m_string.h"

class THD;

enum server_push_kind
{
  SERVER_PUSH_NOTIFY= 1,
  SERVER_PUSH_SESSION_OVERFLOW= 2,
  SERVER_PUSH_CHANNEL_OVERFLOW= 3
};

/* The error code under 0xFF that marks a push packet; progress reports use 0xFFFF. */
#define SERVER_PUSH_PACKET_CODE 0xFFFE

/**
  Write one push packet on thd->net and flush it.
  Only the connection's own thread may call this. Does nothing unless the client negotiated
  MARIADB_CLIENT_SERVER_PUSH. channel and payload are utf8mb4; they are converted to the session's
  character_set_results.
  @retval false written (or nothing to do)
  @retval true  the write failed
*/
bool server_push_write(THD *thd, server_push_kind kind, my_thread_id notifier,
                       const LEX_CSTRING &channel, const LEX_CSTRING &payload);

#endif /* SQL_SERVER_PUSH_INCLUDED */
