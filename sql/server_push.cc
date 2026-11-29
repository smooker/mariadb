/*
  Server push. SCteam, mariadb-notify. See server_push.h.
*/

#include "mariadb.h"
#include "sql_class.h"
#include "server_push.h"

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
