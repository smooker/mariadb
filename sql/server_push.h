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

/* server_push_queue_size: the most messages queued for one listening session (global, dynamic) */
extern ulong server_push_queue_size;

/* The longest payload NOTIFY accepts, in bytes of the notifier's character_set_results. */
#define SERVER_PUSH_MAX_PAYLOAD 1024

struct LEX;
class String;

/**
  LISTEN db.table | channel. A table channel needs the base table or view to exist and SELECT on it;
  a free channel (no dot) is open to all. Refused for a client without MARIADB_CLIENT_SERVER_PUSH.
  @retval false subscribed (an error is set otherwise)
*/
bool server_push_listen_cmd(THD *thd, LEX *lex);

/** UNLISTEN db.table | channel | *. A channel not listened to is no error. */
bool server_push_unlisten_cmd(THD *thd, LEX *lex);

/** Unhook and free the session's subscriptions and queue; called at THD cleanup. */
void server_push_session_end(THD *thd);

/**
  The registry key of a channel given as one string (NOTIFY's first argument, utf8mb4): split at the first
  dot into db and table, each normalised as a table identifier (lower_case_table_names); no dot: as is.
*/
void server_push_channel_key(const char *channel, size_t length, String *key);

/* The most entries one transaction keeps per channel; one more turns them into one channel overflow. */
#define SERVER_PUSH_TX_CAP 100
/* The whole transaction (review C3): past these, one session overflow to every listener instead of the log. */
#define SERVER_PUSH_TX_MAX_ENTRIES 10000
#define SERVER_PUSH_TX_MAX_BYTES (4UL * 1024 * 1024)
/* The most channels one session may listen on (review C3). */
#define SERVER_PUSH_MAX_LISTENS 1000
/* The longest channel name, in characters: a qualified identifier. */
#define SERVER_PUSH_MAX_CHANNEL_CHARS (NAME_CHAR_LEN * 2 + 1)

struct st_savepoint;

/** NOTIFY: record (channel, payload), both utf8mb4, on the session's open transaction. */
bool server_push_record(THD *thd, const char *channel, size_t channel_length,
                        const char *payload, size_t payload_length);
/** The transaction committed: hand its records to the listeners' queues (listeners resolved now). */
void server_push_commit(THD *thd);
/** The transaction rolled back: drop its records. */
void server_push_rollback(THD *thd);
/** SAVEPOINT sv was set / the transaction rolled back to sv. */
void server_push_savepoint(THD *thd, st_savepoint *sv);
void server_push_rollback_to_savepoint(THD *thd, st_savepoint *sv);
/** Write every queued message of this session as push packets; the session's own thread only. */
void server_push_drain(THD *thd);

/** Messages wait in this session's queue. */
bool server_push_pending(THD *thd);

/**
  Set by the generic thread pool: wake an idle pool connection whose queue got a message. Called with
  LOCK_server_push held, for a session still in the registry. NULL without the pool.
*/
extern void (*server_push_pool_wake)(THD *thd);

/** The session's eventfd, signalled when its queue gets a message; -1 when it does not listen. */
int server_push_eventfd(THD *thd);

/**
  Wait for the next command of a listening session: on its socket (and what vio already buffered) and on its
  eventfd. Pushes arriving meanwhile are written and the wait goes on with the time that is left.
  @return the seconds left of timeout_sec when the socket became readable, 0 when the time is up
*/
uint server_push_wait_command(THD *thd, uint timeout_sec);

#endif /* SQL_SERVER_PUSH_INCLUDED */
