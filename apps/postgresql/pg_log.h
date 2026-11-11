#include <ampi/PostgreSqlAPI.h>
#include <postgresql/libpq-fe.h>

#include <optional>
#include <string>

namespace pg_log {
std::optional<string> print_pg_event(AmEvent *ev);
void                  log_pg_event(AmEvent *ev);
string print_pg_conn_status(const char *name, ConnStatusType conn_status, PostgresPollingStatusType poll_status,
                            PGpipelineStatus pipe_status);
} // namespace pg_log
