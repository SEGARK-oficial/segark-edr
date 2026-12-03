"""Why a feed batch failed, and what the agent must be told (agent contract: 2xx removes the batch from its queue,
429/5xx makes it send the very same batch again, 400/413 move it to its dead-letter queue).

* ``UNAVAILABLE``: a store is down, slow, full or refusing the gateway (a connection, a timeout, a full disk, a
  read-only table, too many parts, a login or grant problem). Nothing about the batch: answer 503 and never count it,
  however long it lasts. The agent keeps the batch, nothing is lost.
* ``RETRY``: possibly about the batch, possibly not (a statement timeout on its alert rows, a deadlock, a schema
  mismatch after a bad deploy, an unknown error). Answer 503, but count the attempt: after
  ``feed_poison_max_attempts`` the batch is quarantined with a 2xx, so it can never stop the agent's queue forever (the
  Windows honeypot stuck 22 h on batch 20, 2026-11-26).
* ``POISON``: the batch itself is the cause and every attempt fails the same way (a value a view cannot convert, a
  row the alert parser rejects, a constraint the row violates). Quarantined at once with a 2xx.

A quarantined batch keeps its body (``feed_quarantine``) for a replay after the fix. A failure that hits the whole
fleet is not about one batch (a bad deploy that breaks every batch's alert rows, a view broken by a migration): when
batches of ``feed_quarantine_brake_devices`` devices were quarantined within ``feed_quarantine_brake_window_s``, the
gateway stops quarantining and answers 503 (the agents keep their batches) until an operator looks (the alert fires).
"""

import re
from enum import StrEnum

from clickhouse_connect.driver.exceptions import DatabaseError as ChDatabaseError
from clickhouse_connect.driver.exceptions import OperationalError as ChOperationalError
from sqlalchemy import exc as sa_exc


class Failure(StrEnum):
    UNAVAILABLE = "unavailable"
    RETRY = "retry"
    POISON = "poison"


# "Code: 252." in the server text, or "exception, code: 252" from the X-ClickHouse-Exception-Code header.
_CH_CODE = re.compile(r"\b[Cc]ode: (\d+)\b")

# ClickHouse error codes (src/Common/ErrorCodes.cpp) that mean the server, not the batch.
CH_UNAVAILABLE = frozenset(
    {
        16,  # NO_SUCH_COLUMN_IN_TABLE: schema older than the gateway (a migration not applied)
        60,  # UNKNOWN_TABLE
        74,  # CANNOT_READ_FROM_FILE_DESCRIPTOR
        75,  # CANNOT_WRITE_TO_FILE_DESCRIPTOR
        76,  # CANNOT_OPEN_FILE
        81,  # UNKNOWN_DATABASE
        115,  # UNKNOWN_SETTING: the server does not know a per-query setting of the insert
        159,  # TIMEOUT_EXCEEDED
        160,  # TOO_SLOW
        164,  # READONLY
        192,  # UNKNOWN_USER
        202,  # TOO_MANY_SIMULTANEOUS_QUERIES
        209,  # SOCKET_TIMEOUT
        210,  # NETWORK_ERROR
        236,  # ABORTED
        241,  # MEMORY_LIMIT_EXCEEDED
        242,  # TABLE_IS_READ_ONLY
        243,  # NOT_ENOUGH_SPACE
        252,  # TOO_MANY_PARTS
        291,  # DATABASE_ACCESS_DENIED
        394,  # QUERY_WAS_CANCELLED
        425,  # SYSTEM_ERROR
        439,  # CANNOT_SCHEDULE_TASK
        452,  # SETTING_CONSTRAINT_VIOLATION: a profile forbids a per-query setting of the insert
        497,  # ACCESS_DENIED
        516,  # AUTHENTICATION_FAILED
        999,  # KEEPER_EXCEPTION
        1000,  # POCO_EXCEPTION
    }
)
# ... and those that mean a value of the batch (typically raised by a materialized view's SELECT).
CH_POISON = frozenset(
    {
        6,  # CANNOT_PARSE_TEXT
        27,  # CANNOT_PARSE_INPUT_ASSERTION_FAILED
        36,  # BAD_ARGUMENTS
        38,  # CANNOT_PARSE_DATE
        41,  # CANNOT_PARSE_DATETIME
        43,  # ILLEGAL_TYPE_OF_ARGUMENT
        44,  # ILLEGAL_COLUMN
        53,  # TYPE_MISMATCH
        69,  # ARGUMENT_OUT_OF_BOUND
        70,  # CANNOT_CONVERT_TYPE
        72,  # CANNOT_PARSE_NUMBER
        117,  # INCORRECT_DATA
        131,  # TOO_LARGE_STRING_SIZE
        321,  # VALUE_IS_OUT_OF_RANGE_OF_DATA_TYPE
        395,  # FUNCTION_THROW_IF_VALUE_IS_NON_ZERO
    }
)

# PostgreSQL SQLSTATE classes that mean the server or the connection: 08 connection exception, 53 insufficient
# resources (disk full, out of memory, too many connections), 57 operator intervention (shutdown; but 57014
# query_canceled, a statement timeout, may be about the batch), 58 system error (I/O), XX internal error.
_PG_UNAVAILABLE_CLASSES = ("08", "53", "57", "58")
_PG_STATEMENT_CANCELED = "57014"
# Python errors raised by the gateway's own processing of the batch's rows: the same rows raise them again.
_PYTHON_POISON = (ValueError, KeyError, TypeError, AttributeError, IndexError, LookupError, ArithmeticError)


def clickhouse_code(exc: BaseException) -> int | None:
    match = _CH_CODE.search(str(exc))
    return int(match.group(1)) if match else None


def _sqlstate(exc: sa_exc.DBAPIError) -> str | None:
    return getattr(exc.orig, "sqlstate", None) or getattr(getattr(exc.orig, "diag", None), "sqlstate", None)


def classify(exc: BaseException) -> Failure:
    if isinstance(exc, ChOperationalError):
        return Failure.UNAVAILABLE
    if isinstance(exc, ChDatabaseError):
        code = clickhouse_code(exc)
        # No ClickHouse code: an HTTP error that did not come from ClickHouse (a 502 of a proxy while it restarts).
        if code is None or code in CH_UNAVAILABLE:
            return Failure.UNAVAILABLE
        return Failure.POISON if code in CH_POISON else Failure.RETRY
    if isinstance(exc, sa_exc.TimeoutError | sa_exc.DisconnectionError | sa_exc.InterfaceError):
        return Failure.UNAVAILABLE  # pool exhausted, connection lost
    if isinstance(exc, sa_exc.DBAPIError):
        if exc.connection_invalidated:
            return Failure.UNAVAILABLE
        state = _sqlstate(exc)
        if isinstance(exc, sa_exc.OperationalError):
            if state is None or (state.startswith(_PG_UNAVAILABLE_CLASSES) and state != _PG_STATEMENT_CANCELED):
                return Failure.UNAVAILABLE
            return Failure.RETRY  # statement timeout, deadlock, serialization failure, lock not available
        if isinstance(exc, sa_exc.IntegrityError | sa_exc.DataError):
            return Failure.POISON  # a row violates a constraint or a type: the same row, the same error
        return Failure.RETRY  # ProgrammingError (schema mismatch after a deploy), InternalError, ...
    if isinstance(exc, OSError):
        return Failure.UNAVAILABLE  # ConnectionError, TimeoutError, a full disk
    if isinstance(exc, _PYTHON_POISON):
        return Failure.POISON
    return Failure.RETRY
