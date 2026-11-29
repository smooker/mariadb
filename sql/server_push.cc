/*
  Server push. SCteam, mariadb-notify. See server_push.h.
*/

#include "mariadb.h"
#include "sql_class.h"
#include "sql_parse.h"
#include "sql_acl.h"
#include "handler.h"
#include "item_func.h"
#include "violite.h"
#include "server_push.h"

#include <poll.h>
#include <sys/eventfd.h>
#include <unistd.h>
#include <algorithm>
#include <deque>
#include <mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <memory>
#include <vector>

struct Server_push_message
{
  server_push_kind kind;
  my_thread_id notifier;
  std::string channel, payload;                  // utf8mb4
};

/* One listening session: its subscriptions (registry keys), its eventfd and its queue. */
class Server_push_session
{
public:
  THD *thd;
  int efd;
  std::mutex lock;                               // guards queue
  std::unordered_set<std::string> subs;          // touched only by the session's own thread
  std::deque<std::shared_ptr<const Server_push_message>> queue;
  bool overflowed= false;                        // the queue holds one session overflow; drop until drained

  explicit Server_push_session(THD *t) :thd(t), efd(eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC)) {}
  ~Server_push_session() { if (efd >= 0) close(efd); }
};

ulong server_push_queue_size= 1000;
void (*server_push_pool_wake)(THD *thd)= nullptr;

/* The registry: channel key -> listening sessions. LOCK_server_push guards it. */
static std::mutex LOCK_server_push;
static std::unordered_map<std::string, std::vector<Server_push_session *>> server_push_registry;

static const uchar server_push_header[2]= { (uchar) (SERVER_PUSH_PACKET_CODE & 0xFF),
                                            (uchar) (SERVER_PUSH_PACKET_CODE >> 8) };

/* Append s, converted from utf8mb4 to the session's result character set, as a length-encoded string. */
static bool store_converted(THD *thd, String *packet, const LEX_CSTRING &s)
{
  CHARSET_INFO *to= thd->variables.character_set_results;
  StringBuffer<256> conv;
  uint errors;
  const char *str= s.str;
  size_t length= s.length;
  if (to && !my_charset_same(to, &my_charset_utf8mb4_general_ci))
  {
    if (conv.copy(s.str, s.length, &my_charset_utf8mb4_general_ci, to, &errors))
      return true;
    str= conv.ptr();
    length= conv.length();
  }
  if (packet->reserve(length + 9))
    return true;
  packet->q_net_store_data((const uchar *) str, length);
  return false;
}

bool server_push_write(THD *thd, server_push_kind kind, my_thread_id notifier,
                       const LEX_CSTRING &channel, const LEX_CSTRING &payload)
{
  DBUG_ENTER("server_push_write");
  if (!(thd->client_capabilities & MARIADB_CLIENT_SERVER_PUSH) || unlikely(!thd->net.vio))
    DBUG_RETURN(false);

  StringBuffer<1280> packet;
  if (packet.reserve(1 + 9))
    DBUG_RETURN(true);
  packet.q_append((char) kind);
  packet.q_net_store_length((ulonglong) notifier);
  if (store_converted(thd, &packet, channel) || store_converted(thd, &packet, payload))
    DBUG_RETURN(true);

  bool error= net_write_command(&thd->net, (uchar) 255, server_push_header, sizeof(server_push_header),
                                (const uchar *) packet.ptr(), packet.length());
  DBUG_RETURN(error);
}

/* --- channel keys ----------------------------------------------------------------------------------------- */

static void append_identifier(String *key, const char *s, size_t length)
{
  if (!lower_case_table_names)
  {
    key->append(s, length);
    return;
  }
  char buf[NAME_LEN * 4 + 1];
  size_t n= files_charset_info->casedn(s, length, buf, sizeof(buf));
  key->append(buf, n);
}

static void table_channel_key(const LEX_CSTRING &db, const LEX_CSTRING &name, String *key)
{
  key->length(0);
  append_identifier(key, db.str, db.length);
  key->append('.');
  append_identifier(key, name.str, name.length);
}

void server_push_channel_key(const char *channel, size_t length, String *key)
{
  const char *dot= (const char *) memchr(channel, '.', length);
  if (!dot)
  {
    key->copy(channel, length, &my_charset_bin);
    return;
  }
  LEX_CSTRING db= { channel, (size_t) (dot - channel) };
  LEX_CSTRING name= { dot + 1, length - (size_t) (dot - channel) - 1 };
  table_channel_key(db, name, key);
}

/* --- LISTEN / UNLISTEN ------------------------------------------------------------------------------------ */

static void registry_remove(Server_push_session *s, const std::string &key)
{
  auto it= server_push_registry.find(key);
  if (it == server_push_registry.end())
    return;
  auto &v= it->second;
  v.erase(std::remove(v.begin(), v.end(), s), v.end());
  if (v.empty())
    server_push_registry.erase(it);
}

bool server_push_listen_cmd(THD *thd, LEX *lex)
{
  DBUG_ENTER("server_push_listen_cmd");
  if (!(thd->client_capabilities & MARIADB_CLIENT_SERVER_PUSH))
  {
    my_error(ER_SERVER_PUSH_NOT_NEGOTIATED, MYF(0));
    DBUG_RETURN(true);
  }

  /*
    A dot belongs only between the db and the table of a table channel: a free channel with a dot would get the
    key of a table channel without its SELECT check, and a dot inside a part would alias two tables (review C1).
  */
  if (memchr(lex->server_push_channel.str, '.', lex->server_push_channel.length) ||
      (lex->server_push_db.length && memchr(lex->server_push_db.str, '.', lex->server_push_db.length)))
  {
    my_error(ER_SERVER_PUSH_BAD_CHANNEL, MYF(0), lex->server_push_db.length ? lex->server_push_db.str :
             lex->server_push_channel.str);
    DBUG_RETURN(true);
  }

  StringBuffer<NAME_LEN * 2 + 2> key;
  if (lex->server_push_db.length)
  {
    /*
      A table channel: SELECT on the base table or view first (no hint of existence without it), then it must
      exist. Nothing is opened, so a session's temporary table of that name plays no part. Under
      lower_case_table_names the names are lowered first, as the parser does for a table reference (review I4).
    */
    LEX_CSTRING db= lex->server_push_db, name= lex->server_push_channel;
    char dbbuf[NAME_LEN * 4 + 1], namebuf[NAME_LEN * 4 + 1];
    if (lower_case_table_names)
    {
      db.length= files_charset_info->casedn_z(db.str, db.length, dbbuf, sizeof(dbbuf));
      db.str= dbbuf;
      name.length= files_charset_info->casedn_z(name.str, name.length, namebuf, sizeof(namebuf));
      name.str= namebuf;
    }
    TABLE_LIST tl;
    tl.init_one_table(&db, &name, &name, TL_READ);
    if (check_single_table_access(thd, SELECT_ACL, &tl, false))
      DBUG_RETURN(true);
    if (!ha_table_exists(thd, &db, &name))
    {
      my_error(ER_SERVER_PUSH_NO_TABLE, MYF(0), db.str, name.str);
      DBUG_RETURN(true);
    }
    table_channel_key(db, name, &key);
  }
  else
    key.copy(lex->server_push_channel.str, lex->server_push_channel.length, &my_charset_bin);

  if (!thd->server_push)
  {
    thd->server_push= new (std::nothrow) Server_push_session(thd);
    if (!thd->server_push || thd->server_push->efd < 0)
    {
      delete thd->server_push;
      thd->server_push= nullptr;
      my_error(ER_OUT_OF_RESOURCES, MYF(0));
      DBUG_RETURN(true);
    }
  }
  Server_push_session *s= thd->server_push;
  std::string k(key.ptr(), key.length());
  if (s->subs.count(k))
    DBUG_RETURN(false);                          // listening already
  if (s->subs.size() >= SERVER_PUSH_MAX_LISTENS)  // review C3: bounded per session
  {
    my_error(ER_SERVER_PUSH_TOO_MANY_LISTENS, MYF(0), (uint) SERVER_PUSH_MAX_LISTENS);
    DBUG_RETURN(true);
  }
  {
    std::lock_guard<std::mutex> g(LOCK_server_push);
    server_push_registry[k].push_back(s);
  }
  s->subs.insert(k);
  DBUG_RETURN(false);
}

bool server_push_unlisten_cmd(THD *thd, LEX *lex)
{
  DBUG_ENTER("server_push_unlisten_cmd");
  Server_push_session *s= thd->server_push;
  if (!s)
    DBUG_RETURN(false);
  std::lock_guard<std::mutex> g(LOCK_server_push);
  if (lex->server_push_all)
  {
    for (const std::string &k : s->subs)
      registry_remove(s, k);
    s->subs.clear();
    DBUG_RETURN(false);
  }
  StringBuffer<NAME_LEN * 2 + 2> key;
  if (lex->server_push_db.length)
    table_channel_key(lex->server_push_db, lex->server_push_channel, &key);
  else
    key.copy(lex->server_push_channel.str, lex->server_push_channel.length, &my_charset_bin);
  std::string k(key.ptr(), key.length());
  registry_remove(s, k);
  s->subs.erase(k);
  DBUG_RETURN(false);
}

/* --- the open transaction's records ------------------------------------------------------------------------ */

/*
  The records of one transaction, in order. At most SERVER_PUSH_TX_CAP + 1 entries are kept per channel: one
  more than the cap is enough to know that the channel overflows, and a savepoint's mark (an index into the
  log) stays exact, because what is not kept comes after the last kept entry of its channel.
  The whole log is bounded too (review C3): past SERVER_PUSH_TX_MAX_ENTRIES entries or SERVER_PUSH_TX_MAX_BYTES
  bytes nothing more is kept and the commit sends one session overflow to every listener instead.
*/
class Server_push_tx
{
public:
  struct Entry { std::string key, payload; };
  struct Mark { SAVEPOINT *sv; size_t size; bool overflow_all; };
  std::vector<Entry> log;
  std::unordered_map<std::string, uint> kept;            // entries in log per key
  size_t bytes= 0;
  bool overflow_all= false;
  std::vector<Mark> marks;

  void truncate(size_t n, bool overflow)
  {
    overflow_all= overflow;
    if (n >= log.size())
      return;
    log.resize(n);
    kept.clear();
    bytes= 0;
    for (const Entry &e : log)
    {
      kept[e.key]++;
      bytes+= e.key.size() + e.payload.size();
    }
  }
};

bool server_push_record(THD *thd, const char *channel, size_t channel_length,
                        const char *payload, size_t payload_length)
{
  if (!thd->server_push_tx)
  {
    thd->server_push_tx= new (std::nothrow) Server_push_tx;
    if (!thd->server_push_tx)
      return true;
  }
  Server_push_tx *tx= thd->server_push_tx;
  if (tx->overflow_all)
    return false;
  StringBuffer<NAME_LEN * 2 + 2> key;
  server_push_channel_key(channel, channel_length, &key);
  std::string k(key.ptr(), key.length());
  uint &n= tx->kept[k];
  if (n > SERVER_PUSH_TX_CAP)
    return false;                                        // this channel overflows already
  if (tx->log.size() >= SERVER_PUSH_TX_MAX_ENTRIES ||
      tx->bytes + k.size() + payload_length > SERVER_PUSH_TX_MAX_BYTES)
  {
    tx->overflow_all= true;                              // review C3: nothing more is kept
    return false;
  }
  tx->log.push_back({ k, std::string(payload, payload_length) });
  tx->bytes+= k.size() + payload_length;
  n++;
  return false;
}

void server_push_rollback(THD *thd)
{
  delete thd->server_push_tx;
  thd->server_push_tx= nullptr;
}

void server_push_savepoint(THD *thd, SAVEPOINT *sv)
{
  Server_push_tx *tx= thd->server_push_tx;
  if (!tx)
  {
    if (!(tx= thd->server_push_tx= new (std::nothrow) Server_push_tx))
      return;
  }
  tx->marks.push_back({ sv, tx->log.size(), tx->overflow_all });
}

void server_push_rollback_to_savepoint(THD *thd, SAVEPOINT *sv)
{
  Server_push_tx *tx= thd->server_push_tx;
  if (!tx)
    return;
  for (size_t i= tx->marks.size(); i-- > 0; )
  {
    if (tx->marks[i].sv == sv)
    {
      tx->truncate(tx->marks[i].size, tx->marks[i].overflow_all);
      tx->marks.resize(i + 1);                           // sv itself stays: ROLLBACK TO keeps the savepoint
      return;
    }
  }
}

/* Append m to s's queue (bounded by server_push_queue_size); LOCK_server_push is held. */
static void server_push_enqueue(Server_push_session *s, const std::shared_ptr<const Server_push_message> &m)
{
  static const uint64_t one= 1;
  {
    std::lock_guard<std::mutex> q(s->lock);
    if (s->overflowed)
      return;                                    // covered by the overflow already queued
    if (s->queue.size() >= server_push_queue_size)
    {
      s->queue.clear();
      s->queue.push_back(std::make_shared<const Server_push_message>(
        Server_push_message{ SERVER_PUSH_SESSION_OVERFLOW, 0, std::string(), std::string() }));
      s->overflowed= true;
    }
    else
      s->queue.push_back(m);
  }
  if (write(s->efd, &one, sizeof(one)) < 0) { /* the counter is full: it is signalled already */ }
  /* a pool connection is woken through the pool, never through its eventfd in a poll set (review C2) */
  if (server_push_pool_wake && s->thd->event_scheduler.data)
    server_push_pool_wake(s->thd);
}

void server_push_commit(THD *thd)
{
  Server_push_tx *tx= thd->server_push_tx;
  if (!tx)
    return;
  thd->server_push_tx= nullptr;
  if (tx->log.empty() && !tx->overflow_all)
  {
    delete tx;
    return;
  }

  /*
    What the transaction sends: per channel either its distinct payloads in order, or one channel overflow;
    or, past the transaction's bound, one session overflow to every listener. Built before the lock, as shared
    immutable messages: the lock only appends pointers (review I6).
  */
  std::vector<std::shared_ptr<const Server_push_message>> out;
  const bool overflow_all= tx->overflow_all;
  if (!overflow_all)
  {
    std::unordered_set<std::string> overflow_sent, seen;  // review C3: hashed, not a linear search
    for (const Server_push_tx::Entry &e : tx->log)
    {
      if (tx->kept[e.key] > SERVER_PUSH_TX_CAP)
      {
        if (overflow_sent.insert(e.key).second)
          out.push_back(std::make_shared<const Server_push_message>(
            Server_push_message{ SERVER_PUSH_CHANNEL_OVERFLOW, thd->thread_id, e.key, std::string() }));
        continue;
      }
      std::string pair= e.key;
      pair.push_back('\0');
      pair.append(e.payload);
      if (!seen.insert(pair).second)
        continue;
      out.push_back(std::make_shared<const Server_push_message>(
        Server_push_message{ SERVER_PUSH_NOTIFY, thd->thread_id, e.key, e.payload }));
    }
  }
  delete tx;

  std::lock_guard<std::mutex> g(LOCK_server_push);
  if (overflow_all)
  {
    auto m= std::make_shared<const Server_push_message>(
      Server_push_message{ SERVER_PUSH_SESSION_OVERFLOW, thd->thread_id, std::string(), std::string() });
    std::unordered_set<Server_push_session *> done;
    for (auto &entry : server_push_registry)
      for (Server_push_session *s : entry.second)
        if (done.insert(s).second)
          server_push_enqueue(s, m);
    return;
  }
  for (const auto &m : out)
  {
    auto it= server_push_registry.find(m->channel);
    if (it == server_push_registry.end())
      continue;
    for (Server_push_session *s : it->second)
      server_push_enqueue(s, m);
  }
}

void server_push_drain(THD *thd)
{
  Server_push_session *s= thd->server_push;
  if (!s)
    return;
  /*
    Only toward the client that negotiated server push: Protocol_local (the SQL service of a plugin) runs on
    this THD with the local client's capabilities swapped in; its packets are not ours, the queue waits for the
    real final packet (review I8).
  */
  if (!(thd->client_capabilities & MARIADB_CLIENT_SERVER_PUSH))
    return;
  /* The counter first, then the queue: a message queued in between is signalled again (review I1). */
  uint64_t counter;
  if (read(s->efd, &counter, sizeof(counter)) < 0) { /* nothing signalled */ }
  std::deque<std::shared_ptr<const Server_push_message>> todo;
  {
    std::lock_guard<std::mutex> q(s->lock);
    todo.swap(s->queue);
    s->overflowed= false;
  }
  if (todo.empty())
    return;
  /*
    A write to a client that is gone fails in net_real_write, which raises an error. Here that error belongs to
    no statement (the diagnostics area may hold the last one's status, or the final packet being sent); net.error
    already marks the connection as broken, so the error is swallowed.
  */
  Dummy_error_handler quiet;
  thd->push_internal_handler(&quiet);
  for (const auto &m : todo)
  {
    LEX_CSTRING channel= { m->channel.data(), m->channel.size() };
    LEX_CSTRING payload= { m->payload.data(), m->payload.size() };
    if (server_push_write(thd, m->kind, m->notifier, channel, payload))
      break;
  }
  thd->pop_internal_handler();
}

bool server_push_pending(THD *thd)
{
  Server_push_session *s= thd->server_push;
  if (!s)
    return false;
  std::lock_guard<std::mutex> q(s->lock);
  return !s->queue.empty();
}

int server_push_eventfd(THD *thd)
{
  return thd->server_push ? thd->server_push->efd : -1;
}

uint server_push_wait_command(THD *thd, uint timeout_sec)
{
  Server_push_session *s= thd->server_push;
  Vio *vio= thd->net.vio;
  if (!s || !vio)
    return timeout_sec;
  const ulonglong deadline= my_interval_timer() + (ulonglong) timeout_sec * 1000000000ULL;
  for (;;)
  {
    if (vio_pending(vio) > 0)                            // a command is buffered already
      break;
    if (thd->net.compress && thd->net.remain_in_buf)     // or already decompressed in net (review I7)
      break;
    ulonglong now= my_interval_timer();
    if (now >= deadline)
      return 0;
    struct pollfd fds[2];
    fds[0].fd= vio_fd(vio);  fds[0].events= POLLIN; fds[0].revents= 0;
    fds[1].fd= s->efd;       fds[1].events= POLLIN; fds[1].revents= 0;
    int ms= (int) MY_MIN((deadline - now) / 1000000ULL + 1, (ulonglong) INT_MAX);
    int n= poll(fds, 2, ms);
    if (n < 0)
    {
      if (errno == EINTR)
        continue;
      break;                                             // let the read report it
    }
    if (n == 0)
      return 0;
    if (fds[0].revents)                                  // a command, a close or an error
      break;
    if (fds[1].revents & POLLIN)
    {
      server_push_drain(thd);
      if (thd->net.error)                                // the client is gone: the read will say so
        break;
    }
  }
  ulonglong now= my_interval_timer();
  return now >= deadline ? 0 : (uint) ((deadline - now + 999999999ULL) / 1000000000ULL);
}

void server_push_session_end(THD *thd)
{
  server_push_rollback(thd);
  Server_push_session *s= thd->server_push;
  if (!s)
    return;
  {
    std::lock_guard<std::mutex> g(LOCK_server_push);
    for (const std::string &k : s->subs)
      registry_remove(s, k);
  }
  thd->server_push= nullptr;
  delete s;
}

/* --- NOTIFY(channel, payload) ----------------------------------------------------------------------------- */

longlong Item_func_notify::val_int()
{
  DBUG_ASSERT(fixed());
  THD *thd= current_thd;
  String *channel= args[0]->val_str(&value_channel);
  String *payload= args[1]->val_str(&value_payload);
  if ((null_value= (!channel || !payload)))
    return 0;
  if (channel->numchars() > SERVER_PUSH_MAX_CHANNEL_CHARS)            // review C3
  {
    my_error(ER_TOO_LONG_IDENT, MYF(0), channel->c_ptr_safe());
    null_value= true;
    return 0;
  }

  /* The limit is on what the notifier would receive: its payload in its character_set_results. */
  CHARSET_INFO *to= thd->variables.character_set_results;
  size_t length= payload->length();
  if (to && !my_charset_same(to, payload->charset()))
  {
    StringBuffer<SERVER_PUSH_MAX_PAYLOAD + 16> conv;
    uint errors;
    if (conv.copy(payload->ptr(), payload->length(), payload->charset(), to, &errors))
      return 0;
    length= conv.length();
  }
  if (length > SERVER_PUSH_MAX_PAYLOAD)
  {
    my_error(ER_SERVER_PUSH_PAYLOAD_TOO_LONG, MYF(0), (uint) SERVER_PUSH_MAX_PAYLOAD);
    null_value= true;
    return 0;
  }

  /* Recorded in utf8mb4, the registry's and the queues' character set. */
  StringBuffer<NAME_LEN * 2 + 2> ch;
  StringBuffer<SERVER_PUSH_MAX_PAYLOAD + 16> pl;
  uint errors;
  if (ch.copy(channel->ptr(), channel->length(), channel->charset(), &my_charset_utf8mb4_general_ci, &errors) ||
      pl.copy(payload->ptr(), payload->length(), payload->charset(), &my_charset_utf8mb4_general_ci, &errors) ||
      server_push_record(thd, ch.ptr(), ch.length(), pl.ptr(), pl.length()))
  {
    my_error(ER_OUT_OF_RESOURCES, MYF(0));
    null_value= true;
    return 0;
  }
  return 1;
}
