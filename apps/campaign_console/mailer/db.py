"""MySQL connection helpers.
- Loads credentials from .env (via app.py at startup).
- Uses PyMySQL to avoid native semaphore issues.
"""
from __future__ import annotations
import os
import re
import secrets
import threading
from datetime import datetime
import pymysql
from pymysql.cursors import DictCursor
from pymysql.constants import ER


_conn_state = threading.local()

_customer_table_state = threading.local()
_TABLE_NAME_PATTERN = re.compile(r"^[A-Za-z0-9_.$]+$")


def _normalize_table(table: str | None) -> str:
    candidate = (table or "").strip()
    if not candidate:
        return "CUSTOMERS"
    if not _TABLE_NAME_PATTERN.match(candidate):
        return "CUSTOMERS"
    return candidate


_DEFAULT_CUSTOMER_TABLE = _normalize_table(os.getenv("DB_CUSTOMER_TABLE", "CUSTOMERS"))
_TEST_CUSTOMER_TABLE = _normalize_table(os.getenv("DB_TEST_CUSTOMER_TABLE", "TESTCUSTOMERS"))


def get_customer_table_options() -> dict[str, str]:
    """Return the physical table names used for each mode."""
    return {"production": _DEFAULT_CUSTOMER_TABLE, "test": _TEST_CUSTOMER_TABLE}


def set_customer_table_mode(mode: str | None):
    """Select the CUSTOMER or TESTCUSTOMER table for the current context."""
    normalized = (mode or "").strip().lower()
    table = _TEST_CUSTOMER_TABLE if normalized == "test" else _DEFAULT_CUSTOMER_TABLE
    _customer_table_state.name = _normalize_table(table)


def clear_customer_table_mode():
    if hasattr(_customer_table_state, "name"):
        delattr(_customer_table_state, "name")
    close_connection()


def get_customer_table_name() -> str:
    table = getattr(_customer_table_state, "name", None)
    return _normalize_table(table or _DEFAULT_CUSTOMER_TABLE)


def _connect():
    """Build a fresh MySQL connection from environment settings."""
    return pymysql.connect(
    host=os.getenv("DB_HOST", "localhost"),
    port=int(os.getenv("DB_PORT", "3306")),
    user=os.getenv("DB_USER"),
    password=os.getenv("DB_PASS"),
    database=os.getenv("DB_NAME"),
    autocommit=True,
    )


class DuplicateCustomerError(Exception):
    """Raised when inserting a customer that already exists."""


class CustomerNotFoundError(Exception):
    """Raised when a requested customer row does not exist."""


class ServiceUserAlreadyExists(Exception):
    """Raised when attempting to create a duplicate service user."""


def get_connection():
    conn = getattr(_conn_state, "connection", None)
    if conn is None:
        conn = _connect()
        _conn_state.connection = conn
        return conn
    try:
        # Ensure the existing connection is alive; reconnect if it dropped.
        conn.ping(reconnect=True)
    except Exception:
        try:
            conn.close()
        except Exception:
            pass
        conn = _connect()
        _conn_state.connection = conn
    return conn


def close_connection():
    conn = getattr(_conn_state, "connection", None)
    if conn is None:
        return
    try:
        conn.close()
    except Exception:
        pass
    finally:
        if hasattr(_conn_state, "connection"):
            delattr(_conn_state, "connection")



def _normalize_tag_name(name: str) -> str:
    """Trim and lowercase for case-insensitive uniqueness."""
    return (name or "").strip().lower()


def fetch_subscribed_customers(tag_names: list[str] | None = None):
    """Returns basic fields needed for sending.
    When tag_names is None or empty: all subscribed customers (respects IS_SUBSCRIBED).
    When tag_names is non-empty: only subscribed customers that have at least one of
    the given tags (OR semantics); each customer appears once (distinct).
    """
    conn = get_connection()
    cur = conn.cursor(DictCursor)
    table = get_customer_table_name()
    if not tag_names:
        cur.execute(
            f"""
            SELECT CUSTID, FIRSTNAME, LASTNAME, EMAIL, UNSUBSCRIBE_TOKEN
            FROM {table}
            WHERE IS_SUBSCRIBED = 1 AND EMAIL IS NOT NULL AND EMAIL <> ''
            """
        )
        rows = cur.fetchall()
    else:
        normalized = [_normalize_tag_name(n) for n in tag_names if _normalize_tag_name(n)]
        if not normalized:
            rows = []  # Tags were asked for but none are usable: never fall back to everyone.
        else:
            placeholders = ", ".join(["%s"] * len(normalized))
            cur.execute(
                f"""
                SELECT DISTINCT c.CUSTID, c.FIRSTNAME, c.LASTNAME, c.EMAIL, c.UNSUBSCRIBE_TOKEN
                FROM {table} c
                INNER JOIN customer_tags ct ON ct.customer_table = %s AND ct.custid = c.CUSTID
                INNER JOIN tags t ON t.id = ct.tag_id AND t.name IN ({placeholders})
                WHERE c.IS_SUBSCRIBED = 1 AND c.EMAIL IS NOT NULL AND c.EMAIL <> ''
                """,
                [table] + normalized,
            )
            rows = cur.fetchall()
    cur.close()
    return rows


def fetch_customer_subscription_stats() -> dict[str, int]:
    """Return total rows, campaign-eligible subscribers, and unsubscribed rows for the current table mode."""
    conn = get_connection()
    cur = conn.cursor(DictCursor)
    table = get_customer_table_name()
    cur.execute(
        f"""
        SELECT
            COUNT(*) AS total,
            SUM(
                CASE
                    WHEN IS_SUBSCRIBED = 1 AND EMAIL IS NOT NULL AND EMAIL <> ''
                    THEN 1 ELSE 0
                END
            ) AS subscribed,
            SUM(CASE WHEN IS_SUBSCRIBED = 0 THEN 1 ELSE 0 END) AS unsubscribed
        FROM {table}
        """
    )
    row = cur.fetchone()
    cur.close()
    if not row:
        return {"total": 0, "subscribed": 0, "unsubscribed": 0}
    return {
        "total": int(row["total"] or 0),
        "subscribed": int(row["subscribed"] or 0),
        "unsubscribed": int(row["unsubscribed"] or 0),
    }


def _blank_to_empty(value: str | None) -> str:
    """All optional columns are defined as NOT NULL in CUSTOMERS."""
    if value is None:
        return ""
    value = value.strip()
    return value or ""


_CUSTOMER_FIELD_SET = """
    CUSTID,
    FIRSTNAME,
    LASTNAME,
    EMAIL,
    COMPANY,
    PHONE,
    COMMENTS,
    IS_SUBSCRIBED,
    UNSUBSCRIBE_TOKEN
"""


def fetch_all_customers():
    """Return every customer with editable fields."""
    conn = get_connection()
    cur = conn.cursor(DictCursor)
    table = get_customer_table_name()
    cur.execute(
    f"""
    SELECT {_CUSTOMER_FIELD_SET}
    FROM {table}
    ORDER BY CUSTID DESC
    """
    )
    rows = cur.fetchall()
    cur.close()
    return rows


def fetch_customers_paginated(
    *,
    search: str | None = None,
    tag_ids: list[int] | None = None,
    subscribed: bool | None = None,
    sort: str | None = None,
    mode: str = "production",
    limit: int = 50,
    offset: int = 0,
):
    """Return a page of customers along with the total count.
    When tag_ids is non-empty, only customers that have ALL of those tags are returned.
    When subscribed is True or False, only rows with IS_SUBSCRIBED matching 1 or 0 are returned.
    Each row is enriched with a 'tags' key: list of {id, name}.
    """
    conn = get_connection()
    normalized_limit = max(1, int(limit))
    normalized_offset = max(0, int(offset))
    table = get_customer_table_name()

    search_params: list[str] = []
    tag_filter_sql = ""
    tag_filter_params: list[str] = []
    if tag_ids:
        tag_ids = [int(x) for x in tag_ids if x]
        if tag_ids:
            placeholders = ", ".join(["%s"] * len(tag_ids))
            tag_filter_sql = f"""
            AND c.CUSTID IN (
                SELECT ct.custid
                FROM customer_tags ct
                WHERE ct.customer_table = %s AND ct.tag_id IN ({placeholders})
                GROUP BY ct.custid
                HAVING COUNT(DISTINCT ct.tag_id) = %s
            )
            """
            tag_filter_params = [table] + tag_ids + [len(tag_ids)]

    use_alias = bool(tag_filter_sql)

    if search:
        term = search.strip().lower()
        if term:
            like = f"%{term}%"
            if use_alias:
                search_where = """
        WHERE (
            LOWER(c.FIRSTNAME) LIKE %s OR
            LOWER(c.LASTNAME) LIKE %s OR
            LOWER(c.EMAIL) LIKE %s OR
            LOWER(c.COMPANY) LIKE %s OR
            LOWER(c.PHONE) LIKE %s OR
            LOWER(c.COMMENTS) LIKE %s
        )
            """ + tag_filter_sql
            else:
                search_where = """
        WHERE (
            LOWER(FIRSTNAME) LIKE %s OR
            LOWER(LASTNAME) LIKE %s OR
            LOWER(EMAIL) LIKE %s OR
            LOWER(COMPANY) LIKE %s OR
            LOWER(PHONE) LIKE %s OR
            LOWER(COMMENTS) LIKE %s
        )
        """
            search_params = [like] * 6
    else:
        if use_alias:
            search_where = "WHERE 1=1 " + tag_filter_sql
        else:
            search_where = ""

    subscribed_params: list[int] = []
    if subscribed is not None:
        alias = "c." if use_alias else ""
        flag = 1 if subscribed else 0
        clause = f"{alias}IS_SUBSCRIBED = %s"
        if search_where.strip():
            search_where = f"{search_where} AND {clause}"
        else:
            search_where = f"WHERE {clause}"
        subscribed_params.append(flag)

    all_params = search_params + tag_filter_params + subscribed_params

    order_sql, order_params = _customer_order_sql(
        sort, "c.CUSTID" if use_alias else f"{table}.CUSTID", mode
    )
    if use_alias:
        count_sql = f"SELECT COUNT(*) AS total FROM {table} c {search_where}"
        field_set = ", ".join(
            f"c.{f.strip()}" for f in _CUSTOMER_FIELD_SET.split(",") if f.strip()
        )
        data_sql = f"""
    SELECT {field_set}
    FROM {table} c
    {search_where}
    {order_sql}
    LIMIT %s OFFSET %s
    """
    else:
        count_sql = f"SELECT COUNT(*) AS total FROM {table} {search_where}"
        data_sql = f"""
    SELECT {_CUSTOMER_FIELD_SET}
    FROM {table}
    {search_where}
    {order_sql}
    LIMIT %s OFFSET %s
    """

    count_cur = conn.cursor()
    count_cur.execute(count_sql, all_params)
    count_row = count_cur.fetchone()
    total = int(count_row[0]) if count_row else 0
    count_cur.close()

    params = list(all_params) + order_params
    params.extend([normalized_limit, normalized_offset])
    data_cur = conn.cursor(DictCursor)
    data_cur.execute(data_sql, params)
    rows = data_cur.fetchall()
    data_cur.close()

    # Attach tags to each row
    if rows:
        custids = [r["CUSTID"] for r in rows]
        tags_by_cust = fetch_tags_for_customers(table, custids)
        for r in rows:
            r["tags"] = tags_by_cust.get(r["CUSTID"], [])

    return rows, total


def fetch_customer_by_id(custid: int, customer_table: str | None = None):
    """Return a single customer row or None. If customer_table is given, use it (avoids thread-local race)."""
    conn = get_connection()
    cur = conn.cursor(DictCursor)
    table = _normalize_table(customer_table) if customer_table else get_customer_table_name()
    cur.execute(
    f"""
    SELECT {_CUSTOMER_FIELD_SET}
    FROM {table}
    WHERE CUSTID = %s
    """,
    (custid,),
    )
    row = cur.fetchone()
    cur.close()
    return row


def fetch_customer_by_email(email: str):
    """Return a single customer row matched by email (case-insensitive)."""
    if not email:
        return None
    conn = get_connection()
    cur = conn.cursor(DictCursor)
    table = get_customer_table_name()
    cur.execute(
    f"""
    SELECT {_CUSTOMER_FIELD_SET}
    FROM {table}
    WHERE LOWER(EMAIL) = LOWER(%s)
    LIMIT 1
    """,
    (email,),
    )
    row = cur.fetchone()
    cur.close()
    return row


def create_customer(
    *,
    email: str,
    firstname: str | None = None,
    lastname: str | None = None,
    company: str | None = None,
    phone: str | None = None,
    comments: str | None = None,
    is_subscribed: bool = True,
) -> dict[str, int | str]:
    """Insert a single subscriber and return metadata."""
    token = secrets.token_hex(32)
    conn = get_connection()
    cur = conn.cursor()
    custid = None
    table = get_customer_table_name()
    try:
        cur.execute(
        f"""
        SELECT 1
        FROM {table}
        WHERE LOWER(EMAIL) = LOWER(%s)
        LIMIT 1
        """,
        (email,),
        )
        if cur.fetchone():
            raise DuplicateCustomerError("Customer already exists.")

        cur.execute(
        f"""
        INSERT INTO {table}
        (FIRSTNAME, LASTNAME, EMAIL, COMPANY, PHONE, COMMENTS, IS_SUBSCRIBED, UNSUBSCRIBE_TOKEN)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
        """,
        (
        _blank_to_empty(firstname),
        _blank_to_empty(lastname),
        email,
        _blank_to_empty(company),
        _blank_to_empty(phone),
        _blank_to_empty(comments),
        "1" if is_subscribed else "0",
        token,
        ),
        )
        custid = cur.lastrowid
    except pymysql.MySQLError as exc:
        if getattr(exc, "errno", None) == ER.DUP_ENTRY:
            raise DuplicateCustomerError("Customer already exists.") from exc
        raise
    finally:
        cur.close()
    return {"custid": custid, "unsubscribe_token": token}


def update_customer(
    custid: int,
    *,
    email: str,
    firstname: str | None = None,
    lastname: str | None = None,
    company: str | None = None,
    phone: str | None = None,
    comments: str | None = None,
    is_subscribed: bool = True,
    customer_table: str | None = None,
    event_source: str = "console",
):
    """Update customer fields or raise errors. If customer_table is given, use it (avoids thread-local race).

    When IS_SUBSCRIBED flips, a row is written to SUBSCRIPTION_EVENTS (source=event_source).
    """
    table = _normalize_table(customer_table) if customer_table else get_customer_table_name()
    conn = get_connection()
    cur = conn.cursor()
    try:
        cur.execute(
        f"""
        SELECT IS_SUBSCRIBED
        FROM {table}
        WHERE CUSTID = %s
        """,
        (custid,),
        )
        current = cur.fetchone()
        if not current:
            raise CustomerNotFoundError(f"CUSTID {custid} not found.")
        was_subscribed = _flag_is_set(current[0])

        cur.execute(
        f"""
        SELECT 1
        FROM {table}
        WHERE LOWER(EMAIL) = LOWER(%s) AND CUSTID <> %s
        LIMIT 1
        """,
        (email, custid),
        )
        if cur.fetchone():
            raise DuplicateCustomerError("Customer already exists.")

        cur.execute(
        f"""
        UPDATE {table}
        SET
            FIRSTNAME = %s,
            LASTNAME = %s,
            EMAIL = %s,
            COMPANY = %s,
            PHONE = %s,
            COMMENTS = %s,
            IS_SUBSCRIBED = %s
        WHERE CUSTID = %s
        """,
        (
        _blank_to_empty(firstname),
        _blank_to_empty(lastname),
        email,
        _blank_to_empty(company),
        _blank_to_empty(phone),
        _blank_to_empty(comments),
        "1" if is_subscribed else "0",
        custid,
        ),
        )
        # Do not treat rowcount == 0 as "not found": MySQL reports rows changed, not matched.
        # If payload is unchanged (e.g. only tags changed), UPDATE matches the row but affects 0 rows.
        if was_subscribed != bool(is_subscribed):
            record_subscription_event(
                customer_table=table,
                custid=custid,
                email=email,
                action="resubscribe" if is_subscribed else "unsubscribe",
                source=event_source,
            )
    except pymysql.MySQLError as exc:
        if getattr(exc, "errno", None) == ER.DUP_ENTRY:
            raise DuplicateCustomerError("Customer already exists.") from exc
        raise
    finally:
        cur.close()


def delete_customer(custid: int):
    """Hard-delete a customer row and their tag assignments."""
    conn = get_connection()
    cur = conn.cursor()
    table = get_customer_table_name()
    try:
        cur.execute(
            "DELETE FROM customer_tags WHERE customer_table = %s AND custid = %s",
            (table, custid),
        )
        cur.execute(
        f"""
        DELETE FROM {table}
        WHERE CUSTID = %s
        """,
        (custid,),
        )
        if cur.rowcount == 0:
            raise CustomerNotFoundError(f"CUSTID {custid} not found.")
    finally:
        cur.close()


def ensure_unsubscribe_token(custid: int, token: str | None = None) -> str:
    """Guarantee a subscriber row has an unsubscribe token and return it."""
    token_value = (token or "").strip()
    if token_value:
        return token_value

    conn = get_connection()
    cur = conn.cursor(DictCursor)
    table = get_customer_table_name()
    try:
        new_token = secrets.token_hex(32)
        cur.execute(
        f"""
        UPDATE {table}
        SET UNSUBSCRIBE_TOKEN = %s
        WHERE CUSTID = %s AND (
            UNSUBSCRIBE_TOKEN IS NULL OR CHAR_LENGTH(TRIM(UNSUBSCRIBE_TOKEN)) = 0
        )
        """,
        (new_token, custid),
        )
        if cur.rowcount:
            return new_token

        cur.execute(
        f"""
        SELECT UNSUBSCRIBE_TOKEN
        FROM {table}
        WHERE CUSTID = %s
        """,
        (custid,),
        )
        row = cur.fetchone()
        if not row:
            raise CustomerNotFoundError(f"CUSTID {custid} not found.")

        existing = (row.get("UNSUBSCRIBE_TOKEN") or "").strip()
        if existing:
            return existing
        raise RuntimeError(f"Unable to ensure unsubscribe token for CUSTID {custid}.")
    finally:
        cur.close()


# --- Tags and customer_tags ---


def ensure_tag_tables():
    """Create tags and customer_tags tables if they do not exist."""
    conn = get_connection()
    cur = conn.cursor()
    try:
        cur.execute("""
        CREATE TABLE IF NOT EXISTS tags (
            id INT AUTO_INCREMENT PRIMARY KEY,
            name VARCHAR(191) NOT NULL,
            UNIQUE KEY tags_name_unique (name)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
        """)
        cur.execute("""
        CREATE TABLE IF NOT EXISTS customer_tags (
            customer_table VARCHAR(64) NOT NULL,
            custid INT NOT NULL,
            tag_id INT NOT NULL,
            PRIMARY KEY (customer_table, custid, tag_id),
            KEY customer_tags_tag_id (tag_id),
            CONSTRAINT customer_tags_tag_fk
                FOREIGN KEY (tag_id) REFERENCES tags (id) ON DELETE CASCADE
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
        """)
    finally:
        cur.close()


def list_tags(*, include_count: bool = False, subscriber_aware: bool = True) -> list[dict]:
    """Return all tags (id, name). When include_count=True, add customer_count per tag (current table only).
    When subscriber_aware=True (default), only customers with IS_SUBSCRIBED=1 and valid EMAIL are counted.
    When subscriber_aware=False, all customers with the tag are counted (for manage-tags UI)."""
    conn = get_connection()
    cur = conn.cursor(DictCursor)
    try:
        if include_count:
            table = get_customer_table_name()
            if subscriber_aware:
                cur.execute(
                    f"""
                    SELECT t.id, t.name,
                        (SELECT COUNT(DISTINCT ct.custid)
                         FROM customer_tags ct
                         INNER JOIN {table} c ON c.CUSTID = ct.custid
                         WHERE ct.tag_id = t.id AND ct.customer_table = %s
                           AND c.IS_SUBSCRIBED = 1 AND c.EMAIL IS NOT NULL AND c.EMAIL <> '') AS customer_count
                    FROM tags t
                    ORDER BY t.name
                    """,
                    (table,),
                )
            else:
                cur.execute(
                    """
                    SELECT t.id, t.name,
                        (SELECT COUNT(DISTINCT ct.custid)
                         FROM customer_tags ct
                         WHERE ct.tag_id = t.id AND ct.customer_table = %s) AS customer_count
                    FROM tags t
                    ORDER BY t.name
                    """,
                    (table,),
                )
        else:
            cur.execute(
                """
                SELECT id, name
                FROM tags
                ORDER BY name
                """
            )
        return cur.fetchall()
    finally:
        cur.close()


def get_or_create_tag(name: str) -> int:
    """Return tag id for the given name; create tag if missing. Name is normalized (trim, lowercase)."""
    canonical = _normalize_tag_name(name)
    if not canonical:
        raise ValueError("Tag name cannot be empty.")
    conn = get_connection()
    cur = conn.cursor(DictCursor)
    try:
        cur.execute("SELECT id FROM tags WHERE name = %s LIMIT 1", (canonical,))
        row = cur.fetchone()
        if row:
            return int(row["id"])
        cur.execute("INSERT INTO tags (name) VALUES (%s)", (canonical,))
        return cur.lastrowid or 0
    except pymysql.MySQLError as exc:
        if getattr(exc, "errno", None) == ER.DUP_ENTRY:
            cur.execute("SELECT id FROM tags WHERE name = %s LIMIT 1", (canonical,))
            row = cur.fetchone()
            if row:
                return int(row["id"])
        raise
    finally:
        cur.close()


def delete_tag(tag_id: int) -> None:
    """Remove a tag and all its customer assignments (CASCADE)."""
    conn = get_connection()
    cur = conn.cursor()
    try:
        cur.execute("DELETE FROM tags WHERE id = %s", (tag_id,))
    finally:
        cur.close()


def set_customer_tags(
    customer_table: str,
    custid: int,
    tag_ids_or_names: list[int | str],
) -> None:
    """Replace tags for one customer. Items can be tag ids (int) or tag names (str)."""
    table = _normalize_table(customer_table)
    tag_ids: list[int] = []
    conn = get_connection()
    cur = conn.cursor()
    try:
        for x in tag_ids_or_names:
            if isinstance(x, int):
                tag_ids.append(x)
            else:
                name = _normalize_tag_name(str(x))
                if name:
                    tid = get_or_create_tag(name)
                    tag_ids.append(tid)
        cur.execute(
            "DELETE FROM customer_tags WHERE customer_table = %s AND custid = %s",
            (table, custid),
        )
        for tag_id in tag_ids:
            cur.execute(
                """
                INSERT IGNORE INTO customer_tags (customer_table, custid, tag_id)
                VALUES (%s, %s, %s)
                """,
                (table, custid, tag_id),
            )
    finally:
        cur.close()


def get_customer_tag_ids(customer_table: str, custid: int) -> list[int]:
    """Return list of tag ids for a customer."""
    table = _normalize_table(customer_table)
    conn = get_connection()
    cur = conn.cursor()
    try:
        cur.execute(
            """
            SELECT tag_id
            FROM customer_tags
            WHERE customer_table = %s AND custid = %s
            ORDER BY tag_id
            """,
            (table, custid),
        )
        return [row[0] for row in cur.fetchall()]
    finally:
        cur.close()


def get_customer_tags(customer_table: str, custid: int) -> list[dict]:
    """Return list of {id, name} for a customer's tags."""
    table = _normalize_table(customer_table)
    conn = get_connection()
    cur = conn.cursor(DictCursor)
    try:
        cur.execute(
            """
            SELECT t.id, t.name
            FROM customer_tags ct
            JOIN tags t ON t.id = ct.tag_id
            WHERE ct.customer_table = %s AND ct.custid = %s
            ORDER BY t.name
            """,
            (table, custid),
        )
        return cur.fetchall()
    finally:
        cur.close()


def fetch_tags_for_customers(
    customer_table: str,
    custids: list[int],
) -> dict[int, list[dict]]:
    """Return dict custid -> list of {id, name} for tags. Empty list if no tags."""
    if not custids:
        return {}
    table = _normalize_table(customer_table)
    conn = get_connection()
    cur = conn.cursor(DictCursor)
    try:
        placeholders = ", ".join(["%s"] * len(custids))
        cur.execute(
            f"""
            SELECT ct.custid, t.id, t.name
            FROM customer_tags ct
            JOIN tags t ON t.id = ct.tag_id
            WHERE ct.customer_table = %s AND ct.custid IN ({placeholders})
            ORDER BY ct.custid, t.name
            """,
            [table] + custids,
        )
        rows = cur.fetchall()
        result: dict[int, list[dict]] = {cid: [] for cid in custids}
        for r in rows:
            cid = r["custid"]
            result[cid].append({"id": r["id"], "name": r["name"]})
        return result
    finally:
        cur.close()


def fetch_user_by_username(username: str):
    """Return a single service user row for authentication."""
    if not username:
        return None
    conn = get_connection()
    cur = conn.cursor(DictCursor)
    try:
        cur.execute(
        """
        SELECT
            id,
            username,
            password_hash,
            password_algo,
            role,
            is_active,
            force_password_reset,
            failed_login_count,
            locked_until,
            last_login_at
        FROM service_users
        WHERE LOWER(username) = LOWER(%s)
        LIMIT 1
        """,
        (username,),
        )
        return cur.fetchone()
    finally:
        cur.close()


def fetch_user_by_id(user_id: int):
    """Look up a service user by id."""
    if not user_id:
        return None
    conn = get_connection()
    cur = conn.cursor(DictCursor)
    try:
        cur.execute(
        """
        SELECT
            id,
            username,
            role,
            is_active,
            force_password_reset,
            failed_login_count,
            locked_until,
            last_login_at
        FROM service_users
        WHERE id = %s
        LIMIT 1
        """,
        (user_id,),
        )
        return cur.fetchone()
    finally:
        cur.close()


def record_successful_login(user_id: int):
    """Reset lockout counters on successful authentication."""
    if not user_id:
        return
    conn = get_connection()
    cur = conn.cursor()
    try:
        cur.execute(
        """
        UPDATE service_users
        SET
            failed_login_count = 0,
            locked_until = NULL,
            last_login_at = UTC_TIMESTAMP()
        WHERE id = %s
        """,
        (user_id,),
        )
    finally:
        cur.close()


def update_failed_login(user_id: int, *, failed_login_count: int, locked_until: datetime | None):
    """Persist a failed-login attempt counter and optional lockout timestamp."""
    if not user_id:
        return
    conn = get_connection()
    cur = conn.cursor()
    try:
        cur.execute(
        """
        UPDATE service_users
        SET
            failed_login_count = %s,
            locked_until = %s
        WHERE id = %s
        """,
        (failed_login_count, locked_until, user_id),
        )
    finally:
        cur.close()


def list_service_users():
    """Return all service users (id, username, role, is_active, last_login_at) for admin UI."""
    conn = get_connection()
    cur = conn.cursor(DictCursor)
    try:
        cur.execute(
            """
            SELECT
                id,
                username,
                role,
                is_active,
                last_login_at
            FROM service_users
            ORDER BY username
            """
        )
        return cur.fetchall()
    finally:
        cur.close()


def create_service_user(
    *,
    email: str,
    password_hash: str,
    role: str = "admin",
    password_algo: str = "pbkdf2_sha256",
    is_active: bool = True,
) -> int:
    """Insert a new operator account."""
    conn = get_connection()
    cur = conn.cursor()
    try:
        cur.execute(
        """
        INSERT INTO service_users
            (username, password_hash, password_algo, role, is_active)
        VALUES
            (%s, %s, %s, %s, %s)
        """,
        (email, password_hash, password_algo, role, 1 if is_active else 0),
        )
        new_id = cur.lastrowid or 0
        # Read it back so the console never reports success for a row that isn't there.
        cur.execute("SELECT id FROM service_users WHERE username = %s", (email,))
        row = cur.fetchone()
        if not row:
            raise RuntimeError(f"Insert into service_users for {email} did not persist (lastrowid={new_id}).")
        return int(row[0])
    except pymysql.MySQLError as exc:
        if getattr(exc, "errno", None) == ER.DUP_ENTRY:
            raise ServiceUserAlreadyExists("User already exists.") from exc
        raise
    finally:
        cur.close()


def update_user_password(user_id: int, *, password_hash: str, password_algo: str = "pbkdf2_sha256"):
    """Update a service user's password and clear force_password_reset."""
    if not user_id:
        return
    conn = get_connection()
    cur = conn.cursor()
    try:
        cur.execute(
            """
            UPDATE service_users
            SET
                password_hash = %s,
                password_algo = %s,
                force_password_reset = 0
            WHERE id = %s
            """,
            (password_hash, password_algo, user_id),
        )
    finally:
        cur.close()


# ── Campaign history ─────────────────────────────────────────────

# The sending worker renews its claim before every email, so a claim this old means it
# died. Must exceed the longest gap between emails (DELAY_MS_MAX plus SMTP retries).
CLAIM_STALE_SECONDS = 300
# A recipient stuck in 'sending' this long was interrupted mid-email.
INTERRUPTED_AFTER_SECONDS = 600


def ensure_campaign_tables():
    """Create CAMPAIGN_SENDS and CAMPAIGN_SEND_RESULTS if they do not exist."""
    conn = get_connection()
    cur = conn.cursor()
    try:
        cur.execute("""
        CREATE TABLE IF NOT EXISTS CAMPAIGN_SENDS (
            SEND_ID          VARCHAR(32)  NOT NULL PRIMARY KEY,
            CAMPAIGN_FILE    VARCHAR(255) NOT NULL,
            SUBJECT          VARCHAR(500) NULL,
            CAMPAIGN_NAME    VARCHAR(255) NULL,
            MODE             VARCHAR(20)  NOT NULL,
            TOTAL_RECIPIENTS INT          NOT NULL DEFAULT 0,
            SENT_COUNT       INT          NOT NULL DEFAULT 0,
            FAILED_COUNT     INT          NOT NULL DEFAULT 0,
            STATUS           VARCHAR(20)  NOT NULL DEFAULT 'queued',
            QUEUED_AT        DATETIME     NULL,
            STARTED_AT       DATETIME     NULL,
            FINISHED_AT      DATETIME     NULL,
            LAST_BATCH_AT    DATETIME     NULL,
            BATCH_SIZE       INT          NULL,
            DELAY_MS         INT          NULL,
            COOLDOWN_SECONDS INT          NULL,
            CLAIMED_BY       VARCHAR(64)  NULL,
            CLAIMED_AT       DATETIME     NULL
        )
        """)
        _migrate_columns = [
            ("CAMPAIGN_NAME", "VARCHAR(255) NULL"),
            ("BATCH_SIZE", "INT NULL"),
            ("DELAY_MS", "INT NULL"),
            ("COOLDOWN_SECONDS", "INT NULL"),
            ("LAST_BATCH_AT", "DATETIME NULL"),
            ("CLAIMED_BY", "VARCHAR(64) NULL"),
            ("CLAIMED_AT", "DATETIME NULL"),
            ("QUEUED_AT", "DATETIME NULL"),
            ("RESTRICT_START", "VARCHAR(5) NULL"),
            ("RESTRICT_END", "VARCHAR(5) NULL"),
            ("ARCHIVED", "TINYINT(1) NOT NULL DEFAULT 0"),
            # JSON list of tag names the send targeted; "[]" = all subscribers,
            # NULL = sent before targets were recorded.
            ("TARGET_TAGS", "TEXT NULL"),
            # 1 = emails carried the open-tracking image. 0 shows as "not tracked", not 0%.
            ("OPEN_TRACKING", "TINYINT(1) NOT NULL DEFAULT 0"),
        ]
        def _is_dup_field(exc):
            errno = getattr(exc, "errno", None)
            if errno == ER.DUP_FIELDNAME:
                return True
            if getattr(exc, "args", ()) and exc.args[0] == ER.DUP_FIELDNAME:
                return True
            return False

        for col, col_type in _migrate_columns:
            try:
                cur.execute(
                    f"ALTER TABLE CAMPAIGN_SENDS ADD COLUMN {col} {col_type}"
                )
            except pymysql.MySQLError as exc:
                if not _is_dup_field(exc):
                    raise
        cur.execute("""
        CREATE TABLE IF NOT EXISTS CAMPAIGN_SEND_RESULTS (
            ID            BIGINT       NOT NULL AUTO_INCREMENT PRIMARY KEY,
            SEND_ID       VARCHAR(32)  NOT NULL,
            CUSTID        INT          NULL,
            EMAIL         VARCHAR(320) NOT NULL,
            FIRSTNAME     VARCHAR(255) NULL,
            LASTNAME      VARCHAR(255) NULL,
            STATUS        VARCHAR(20)  NOT NULL DEFAULT 'pending',
            ERROR_MESSAGE TEXT         NULL,
            ATTEMPTED_AT  DATETIME     NULL,
            SENT_BY       VARCHAR(64)  NULL,
            INDEX idx_send_id (SEND_ID),
            INDEX idx_send_status (SEND_ID, STATUS)
        )
        """)
        _result_migrations = [
            ("CUSTID", "INT NULL"),
            # Scheduler process (host:pid) that sent this email.
            ("SENT_BY", "VARCHAR(64) NULL"),
            # Open tracking. FIRST/LAST/COUNT exclude opens that look automatic
            # (mail app preloading), which only set AUTO_OPENED_AT.
            ("OPEN_TOKEN", "CHAR(32) NULL"),
            ("FIRST_OPENED_AT", "DATETIME NULL"),
            ("LAST_OPENED_AT", "DATETIME NULL"),
            ("OPEN_COUNT", "INT NOT NULL DEFAULT 0"),
            ("AUTO_OPENED_AT", "DATETIME NULL"),
        ]
        for col, col_type in _result_migrations:
            try:
                cur.execute(
                    f"ALTER TABLE CAMPAIGN_SEND_RESULTS ADD COLUMN {col} {col_type}"
                )
            except pymysql.MySQLError as exc:
                if not _is_dup_field(exc):
                    raise
        try:
            cur.execute(
                "ALTER TABLE CAMPAIGN_SEND_RESULTS CHANGE COLUMN SENT_AT ATTEMPTED_AT DATETIME NULL"
            )
        except pymysql.MySQLError:
            pass
        for index_sql in (
            "ADD INDEX idx_send_status (SEND_ID, STATUS)",
            "ADD UNIQUE INDEX idx_open_token (OPEN_TOKEN)",
            "ADD INDEX idx_result_custid (CUSTID)",
        ):
            try:
                cur.execute(f"ALTER TABLE CAMPAIGN_SEND_RESULTS {index_sql}")
            except pymysql.MySQLError:
                pass
        cur.execute("""
        CREATE TABLE IF NOT EXISTS EMAIL_OPEN_EVENTS (
            ID          BIGINT       NOT NULL AUTO_INCREMENT PRIMARY KEY,
            RESULT_ID   BIGINT       NOT NULL,
            SEND_ID     VARCHAR(32)  NOT NULL,
            CUSTID      INT          NULL,
            OPENED_AT   DATETIME     NOT NULL,
            CLIENT_TYPE VARCHAR(20)  NOT NULL,
            USER_AGENT  VARCHAR(255) NULL,
            INDEX idx_open_result (RESULT_ID),
            INDEX idx_open_send (SEND_ID)
        )
        """)
    finally:
        cur.close()


def insert_campaign_send(
    send_id: str,
    campaign_file: str,
    subject: str | None,
    campaign_name: str | None,
    mode: str,
    total_recipients: int,
    *,
    batch_size: int | None = None,
    delay_ms: int | None = None,
    cooldown_seconds: int | None = None,
    restrict_start: str | None = None,
    restrict_end: str | None = None,
    target_tags: list[str] | None = None,
    open_tracking: bool = False,
):
    """Create the initial CAMPAIGN_SENDS row when a campaign is queued.

    target_tags: tag names the send was limited to; None/empty means all subscribers.
    """
    import json
    target_json = json.dumps(sorted({t.strip() for t in (target_tags or []) if t and t.strip()}))
    conn = get_connection()
    cur = conn.cursor()
    try:
        cur.execute(
        """
        INSERT INTO CAMPAIGN_SENDS
            (SEND_ID, CAMPAIGN_FILE, SUBJECT, CAMPAIGN_NAME, MODE, TOTAL_RECIPIENTS,
             STATUS, QUEUED_AT, BATCH_SIZE, DELAY_MS, COOLDOWN_SECONDS,
             RESTRICT_START, RESTRICT_END, TARGET_TAGS, OPEN_TRACKING)
        VALUES
            (%s, %s, %s, %s, %s, %s, 'queued', UTC_TIMESTAMP(), %s, %s, %s, %s, %s, %s, %s)
        """,
        (send_id, campaign_file, subject, campaign_name, mode, total_recipients,
         batch_size, delay_ms, cooldown_seconds, restrict_start or None, restrict_end or None,
         target_json, 1 if open_tracking else 0),
        )
    finally:
        cur.close()


def activate_campaign_send(send_id: str):
    """Transition a queued send to running after recipients are populated."""
    conn = get_connection()
    cur = conn.cursor()
    try:
        cur.execute(
        """
        UPDATE CAMPAIGN_SENDS
        SET STATUS = 'running', STARTED_AT = UTC_TIMESTAMP()
        WHERE SEND_ID = %s AND STATUS = 'queued'
        """,
        (send_id,),
        )
    finally:
        cur.close()


def bulk_insert_send_recipients(send_id: str, customer_rows: list[dict]):
    """Bulk-insert all recipients as 'pending' for a given send."""
    if not customer_rows:
        return
    conn = get_connection()
    cur = conn.cursor()
    try:
        values = []
        for r in customer_rows:
            values.append((
                send_id,
                r.get("CUSTID"),
                r.get("EMAIL", "").strip(),
                r.get("FIRSTNAME"),
                r.get("LASTNAME"),
                secrets.token_hex(16),
            ))
        cur.executemany(
        """
        INSERT INTO CAMPAIGN_SEND_RESULTS
            (SEND_ID, CUSTID, EMAIL, FIRSTNAME, LASTNAME, OPEN_TOKEN, STATUS)
        VALUES
            (%s, %s, %s, %s, %s, %s, 'pending')
        """,
        values,
        )
    finally:
        cur.close()


def insert_send_result(
    send_id: str,
    email: str,
    firstname: str | None,
    lastname: str | None,
    status: str,
    error_message: str | None = None,
):
    """Record the outcome of a single recipient email attempt."""
    conn = get_connection()
    cur = conn.cursor()
    try:
        cur.execute(
        """
        INSERT INTO CAMPAIGN_SEND_RESULTS
            (SEND_ID, EMAIL, FIRSTNAME, LASTNAME, STATUS, ERROR_MESSAGE, ATTEMPTED_AT)
        VALUES
            (%s, %s, %s, %s, %s, %s, UTC_TIMESTAMP())
        """,
        (send_id, email, firstname, lastname, status, error_message),
        )
    finally:
        cur.close()


def fetch_pending_recipients(send_id: str, limit: int = 25) -> list[dict]:
    """Fetch the next batch of pending recipients for a send."""
    conn = get_connection()
    cur = conn.cursor(DictCursor)
    try:
        cur.execute(
        """
        SELECT ID, SEND_ID, CUSTID, EMAIL, FIRSTNAME, LASTNAME, OPEN_TOKEN
        FROM CAMPAIGN_SEND_RESULTS
        WHERE SEND_ID = %s AND STATUS = 'pending'
        ORDER BY ID ASC
        LIMIT %s
        """,
        (send_id, limit),
        )
        return cur.fetchall()
    finally:
        cur.close()


def claim_recipient(result_id: int, worker_id: str) -> bool:
    """Atomically move one recipient from 'pending' to 'sending'.

    Returns False if another process already took it. Every campaign email must be
    preceded by a successful claim: this is what guarantees one copy per recipient.
    """
    conn = get_connection()
    cur = conn.cursor()
    try:
        cur.execute(
        """
        UPDATE CAMPAIGN_SEND_RESULTS
        SET STATUS = 'sending', SENT_BY = %s, ATTEMPTED_AT = UTC_TIMESTAMP()
        WHERE ID = %s AND STATUS = 'pending'
        """,
        (worker_id[:64], result_id),
        )
        return cur.rowcount == 1
    finally:
        cur.close()


def fail_interrupted_recipients(send_id: str | None = None) -> int:
    """Fail recipients stuck in 'sending' because their process died mid-email.

    They are never retried automatically: the email may already have gone out.
    """
    conn = get_connection()
    cur = conn.cursor()
    try:
        sql = """
        UPDATE CAMPAIGN_SEND_RESULTS
        SET STATUS = 'failed',
            ERROR_MESSAGE = 'Interrupted while sending; the email may have been sent.'
        WHERE STATUS = 'sending'
          AND TIMESTAMPDIFF(SECOND, ATTEMPTED_AT, UTC_TIMESTAMP()) > %s
        """
        params: list = [INTERRUPTED_AFTER_SECONDS]
        if send_id:
            sql += " AND SEND_ID = %s"
            params.append(send_id)
        cur.execute(sql, params)
        return int(cur.rowcount or 0)
    finally:
        cur.close()


def mark_recipient_sent(result_id: int):
    """Mark a single queued recipient as successfully sent."""
    conn = get_connection()
    cur = conn.cursor()
    try:
        cur.execute(
        """
        UPDATE CAMPAIGN_SEND_RESULTS
        SET STATUS = 'sent', ERROR_MESSAGE = NULL, ATTEMPTED_AT = UTC_TIMESTAMP()
        WHERE ID = %s
        """,
        (result_id,),
        )
    finally:
        cur.close()


def mark_recipient_failed(result_id: int, error_message: str | None = None):
    """Mark a single queued recipient as failed."""
    conn = get_connection()
    cur = conn.cursor()
    try:
        cur.execute(
        """
        UPDATE CAMPAIGN_SEND_RESULTS
        SET STATUS = 'failed', ERROR_MESSAGE = %s, ATTEMPTED_AT = UTC_TIMESTAMP()
        WHERE ID = %s
        """,
        (error_message, result_id),
        )
    finally:
        cur.close()


def update_send_progress(
    send_id: str,
    sent_count: int,
    failed_count: int,
    *,
    touch_last_batch: bool = True,
):
    """Write SENT_COUNT/FAILED_COUNT; optionally bump LAST_BATCH_AT after a batch."""
    conn = get_connection()
    cur = conn.cursor()
    try:
        if touch_last_batch:
            cur.execute(
            """
            UPDATE CAMPAIGN_SENDS
            SET SENT_COUNT = %s,
                FAILED_COUNT = %s,
                LAST_BATCH_AT = UTC_TIMESTAMP()
            WHERE SEND_ID = %s
            """,
            (sent_count, failed_count, send_id),
            )
        else:
            cur.execute(
            """
            UPDATE CAMPAIGN_SENDS
            SET SENT_COUNT = %s,
                FAILED_COUNT = %s
            WHERE SEND_ID = %s
            """,
            (sent_count, failed_count, send_id),
            )
    finally:
        cur.close()


def update_campaign_send_finished(
    send_id: str,
    status: str,
    sent_count: int,
    failed_count: int,
):
    """Mark a campaign send as completed, failed, or cancelled."""
    conn = get_connection()
    cur = conn.cursor()
    try:
        cur.execute(
        """
        UPDATE CAMPAIGN_SENDS
        SET STATUS = %s,
            SENT_COUNT = %s,
            FAILED_COUNT = %s,
            FINISHED_AT = UTC_TIMESTAMP()
        WHERE SEND_ID = %s
        """,
        (status, sent_count, failed_count, send_id),
        )
    finally:
        cur.close()


def get_send_status(send_id: str) -> dict | None:
    """Return status, counts, and control parameters for a send."""
    conn = get_connection()
    cur = conn.cursor(DictCursor)
    try:
        cur.execute(
        """
        SELECT SEND_ID, CAMPAIGN_FILE, SUBJECT, CAMPAIGN_NAME, MODE,
               TOTAL_RECIPIENTS, SENT_COUNT, FAILED_COUNT, STATUS,
               QUEUED_AT, STARTED_AT, FINISHED_AT, LAST_BATCH_AT,
               BATCH_SIZE, DELAY_MS, COOLDOWN_SECONDS,
               RESTRICT_START, RESTRICT_END
        FROM CAMPAIGN_SENDS
        WHERE SEND_ID = %s
        """,
        (send_id,),
        )
        return cur.fetchone()
    finally:
        cur.close()


def update_send_controls(
    send_id: str,
    *,
    batch_size: int | None = None,
    delay_ms: int | None = None,
    cooldown_seconds: int | None = None,
):
    """Update mutable send parameters mid-flight."""
    updates = []
    params: list = []
    if batch_size is not None:
        updates.append("BATCH_SIZE = %s")
        params.append(batch_size)
    if delay_ms is not None:
        updates.append("DELAY_MS = %s")
        params.append(delay_ms)
    if cooldown_seconds is not None:
        updates.append("COOLDOWN_SECONDS = %s")
        params.append(cooldown_seconds)
    if not updates:
        return
    params.append(send_id)
    conn = get_connection()
    cur = conn.cursor()
    try:
        cur.execute(
            f"UPDATE CAMPAIGN_SENDS SET {', '.join(updates)} WHERE SEND_ID = %s",
            params,
        )
    finally:
        cur.close()


def pause_send(send_id: str) -> bool:
    """Pause a running send."""
    conn = get_connection()
    cur = conn.cursor()
    try:
        cur.execute(
        """
        UPDATE CAMPAIGN_SENDS
        SET STATUS = 'paused'
        WHERE SEND_ID = %s AND STATUS = 'running'
        """,
        (send_id,),
        )
        return cur.rowcount > 0
    finally:
        cur.close()


def resume_send(send_id: str) -> bool:
    """Resume a paused send."""
    conn = get_connection()
    cur = conn.cursor()
    try:
        cur.execute(
        """
        UPDATE CAMPAIGN_SENDS
        SET STATUS = 'running'
        WHERE SEND_ID = %s AND STATUS = 'paused'
        """,
        (send_id,),
        )
        return cur.rowcount > 0
    finally:
        cur.close()


def cancel_send(send_id: str) -> bool:
    """Cancel a running or paused send, syncing aggregate counts from results."""
    conn = get_connection()
    cur = conn.cursor()
    try:
        cur.execute(
        """
        UPDATE CAMPAIGN_SENDS
        SET STATUS = 'cancelled', FINISHED_AT = UTC_TIMESTAMP()
        WHERE SEND_ID = %s AND STATUS IN ('running', 'paused', 'queued')
        """,
        (send_id,),
        )
        changed = cur.rowcount > 0
    finally:
        cur.close()
    if changed:
        reconcile_send_counts(send_id)
    return changed


def fetch_ready_sends() -> list[dict]:
    """Find running sends whose cooldown has elapsed (scheduler query)."""
    conn = get_connection()
    cur = conn.cursor(DictCursor)
    try:
        cur.execute(
        """
        SELECT *
        FROM CAMPAIGN_SENDS
        WHERE STATUS = 'running'
          AND (LAST_BATCH_AT IS NULL
               OR TIMESTAMPDIFF(SECOND, LAST_BATCH_AT, UTC_TIMESTAMP())
                  >= COALESCE(COOLDOWN_SECONDS, 0))
        ORDER BY STARTED_AT ASC
        """
        )
        return cur.fetchall()
    finally:
        cur.close()


def claim_send(send_id: str, worker_id: str) -> bool:
    """Atomically claim a send for this worker."""
    conn = get_connection()
    cur = conn.cursor()
    try:
        cur.execute(
        """
        UPDATE CAMPAIGN_SENDS
        SET CLAIMED_BY = %s, CLAIMED_AT = UTC_TIMESTAMP()
        WHERE SEND_ID = %s
          AND STATUS = 'running'
          AND (CLAIMED_BY IS NULL
               OR CLAIMED_BY = %s
               OR TIMESTAMPDIFF(SECOND, CLAIMED_AT, UTC_TIMESTAMP()) > %s)
        """,
        (worker_id, send_id, worker_id, CLAIM_STALE_SECONDS),
        )
        return cur.rowcount > 0
    finally:
        cur.close()


def renew_claim(send_id: str, worker_id: str) -> bool:
    """Extend this worker's claim. Returns False if another worker now holds it."""
    conn = get_connection()
    cur = conn.cursor()
    try:
        cur.execute(
        """
        UPDATE CAMPAIGN_SENDS
        SET CLAIMED_AT = UTC_TIMESTAMP()
        WHERE SEND_ID = %s AND CLAIMED_BY = %s
        """,
        (send_id, worker_id),
        )
        if cur.rowcount > 0:
            return True
        # MySQL reports 0 rows when CLAIMED_AT is already the current second.
        cur.execute(
        "SELECT 1 FROM CAMPAIGN_SENDS WHERE SEND_ID = %s AND CLAIMED_BY = %s",
        (send_id, worker_id),
        )
        return cur.fetchone() is not None
    finally:
        cur.close()


def release_claim(send_id: str, worker_id: str):
    """Clear this worker's claim after batch processing; leaves other workers' claims alone."""
    conn = get_connection()
    cur = conn.cursor()
    try:
        cur.execute(
        """
        UPDATE CAMPAIGN_SENDS
        SET CLAIMED_BY = NULL, CLAIMED_AT = NULL
        WHERE SEND_ID = %s AND CLAIMED_BY = %s
        """,
        (send_id, worker_id),
        )
    finally:
        cur.close()


def fetch_send_recipients_paginated(
    send_id: str,
    *,
    status_filter: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> tuple[list[dict], int]:
    """Return a page of recipients for a send with total count."""
    conn = get_connection()
    normalized_limit = max(1, int(limit))
    normalized_offset = max(0, int(offset))
    where = "WHERE SEND_ID = %s"
    params: list = [send_id]
    if status_filter:
        where += " AND STATUS = %s"
        params.append(status_filter)
    count_cur = conn.cursor()
    try:
        count_cur.execute(
            f"SELECT COUNT(*) FROM CAMPAIGN_SEND_RESULTS {where}", params
        )
        total = int(count_cur.fetchone()[0])
    finally:
        count_cur.close()
    data_cur = conn.cursor(DictCursor)
    try:
        data_cur.execute(
            f"""
            SELECT ID, CUSTID, EMAIL, FIRSTNAME, LASTNAME,
                   STATUS, ERROR_MESSAGE, ATTEMPTED_AT
            FROM CAMPAIGN_SEND_RESULTS
            {where}
            ORDER BY ID ASC
            LIMIT %s OFFSET %s
            """,
            params + [normalized_limit, normalized_offset],
        )
        rows = data_cur.fetchall()
    finally:
        data_cur.close()
    return rows, total


def fetch_campaign_history(mode_filter: str | None = None):
    """Return all campaign sends ordered by most recent first. Excludes archived."""
    conn = get_connection()
    cur = conn.cursor(DictCursor)
    try:
        if mode_filter:
            cur.execute(
            """
            SELECT * FROM CAMPAIGN_SENDS
            WHERE MODE = %s AND (ARCHIVED IS NULL OR ARCHIVED = 0)
            ORDER BY STARTED_AT DESC
            """,
            (mode_filter,),
            )
        else:
            cur.execute(
            """
            SELECT * FROM CAMPAIGN_SENDS
            WHERE ARCHIVED IS NULL OR ARCHIVED = 0
            ORDER BY STARTED_AT DESC
            """,
            )
        return cur.fetchall()
    finally:
        cur.close()


def archive_campaign_send(send_id: str) -> bool:
    """Mark a campaign send as archived so it no longer appears in the history list. Returns True if updated."""
    conn = get_connection()
    cur = conn.cursor()
    try:
        cur.execute(
            """
            UPDATE CAMPAIGN_SENDS
            SET ARCHIVED = 1
            WHERE SEND_ID = %s
            """,
            (send_id,),
        )
        return cur.rowcount > 0
    finally:
        cur.close()


def fetch_campaign_detail(send_id: str):
    """Return the campaign send row and all per-recipient results."""
    conn = get_connection()
    cur = conn.cursor(DictCursor)
    try:
        cur.execute(
        "SELECT * FROM CAMPAIGN_SENDS WHERE SEND_ID = %s",
        (send_id,),
        )
        send_row = cur.fetchone()
        if not send_row:
            return None, []
        cur.execute(
        """
        SELECT * FROM CAMPAIGN_SEND_RESULTS
        WHERE SEND_ID = %s
        ORDER BY ID ASC
        """,
        (send_id,),
        )
        results = cur.fetchall()
        return send_row, results
    finally:
        cur.close()


def fetch_sent_emails_for_send(send_id: str) -> set[str]:
    """Return the set of email addresses already successfully sent for a given send."""
    conn = get_connection()
    cur = conn.cursor()
    try:
        cur.execute(
        """
        SELECT EMAIL FROM CAMPAIGN_SEND_RESULTS
        WHERE SEND_ID = %s AND STATUS = 'sent'
        """,
        (send_id,),
        )
        return {row[0] for row in cur.fetchall()}
    finally:
        cur.close()


def count_send_results(send_id: str) -> dict[str, int]:
    """Return counts of pending/sending/sent/failed recipients for a send."""
    conn = get_connection()
    cur = conn.cursor()
    try:
        cur.execute(
        """
        SELECT STATUS, COUNT(*) AS cnt
        FROM CAMPAIGN_SEND_RESULTS
        WHERE SEND_ID = %s
        GROUP BY STATUS
        """,
        (send_id,),
        )
        result = {"pending": 0, "sending": 0, "sent": 0, "failed": 0}
        for row in cur.fetchall():
            result[row[0]] = int(row[1])
        return result
    finally:
        cur.close()


def reconcile_send_counts(
    send_id: str,
    *,
    touch_last_batch: bool = False,
) -> dict[str, int]:
    """Align CAMPAIGN_SENDS.SENT_COUNT/FAILED_COUNT with CAMPAIGN_SEND_RESULTS.

    Recipient rows are the source of truth; aggregate counters can lag if a worker
    dies between marking recipients and writing progress.

    By default does not bump LAST_BATCH_AT (safe for startup repair / batch seeding).
    Pass touch_last_batch=True after finishing a real send batch.
    """
    counts = count_send_results(send_id)
    update_send_progress(
        send_id,
        counts["sent"],
        counts["failed"],
        touch_last_batch=touch_last_batch,
    )
    return counts


def reconcile_finished_send_counts() -> int:
    """Repair SENT_COUNT/FAILED_COUNT on finished sends that drifted from results.

    Returns the number of CAMPAIGN_SENDS rows updated.
    """
    conn = get_connection()
    cur = conn.cursor()
    try:
        cur.execute(
        """
        UPDATE CAMPAIGN_SENDS s
        LEFT JOIN (
            SELECT
                SEND_ID,
                SUM(CASE WHEN STATUS = 'sent' THEN 1 ELSE 0 END) AS sent_cnt,
                SUM(CASE WHEN STATUS = 'failed' THEN 1 ELSE 0 END) AS failed_cnt
            FROM CAMPAIGN_SEND_RESULTS
            GROUP BY SEND_ID
        ) r ON r.SEND_ID = s.SEND_ID
        SET
            s.SENT_COUNT = COALESCE(r.sent_cnt, 0),
            s.FAILED_COUNT = COALESCE(r.failed_cnt, 0)
        WHERE s.STATUS IN ('completed', 'cancelled', 'failed')
          AND (
            s.SENT_COUNT <> COALESCE(r.sent_cnt, 0)
            OR s.FAILED_COUNT <> COALESCE(r.failed_cnt, 0)
          )
        """
        )
        return int(cur.rowcount or 0)
    finally:
        cur.close()


def fetch_active_send() -> dict | None:
    """Return the currently running send, if any."""
    conn = get_connection()
    cur = conn.cursor(DictCursor)
    try:
        cur.execute(
        """
        SELECT SEND_ID, CAMPAIGN_FILE, SUBJECT, CAMPAIGN_NAME,
               STATUS, TOTAL_RECIPIENTS, SENT_COUNT, FAILED_COUNT
        FROM CAMPAIGN_SENDS
        WHERE STATUS IN ('queued', 'running')
        ORDER BY STARTED_AT DESC
        LIMIT 1
        """
        )
        return cur.fetchone()
    finally:
        cur.close()


# ── Individual / welcome email send log ───────────────────────────

WELCOME_SOURCES = ("console_welcome", "website_signup")
WEBSITE_WELCOME_TEMPLATE = "welcome-email.html"


def ensure_individual_email_tables():
    """Create INDIVIDUAL_EMAIL_SENDS if it does not exist."""
    conn = get_connection()
    cur = conn.cursor()
    try:
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS INDIVIDUAL_EMAIL_SENDS (
                ID             BIGINT       NOT NULL AUTO_INCREMENT PRIMARY KEY,
                CUSTID         INT          NULL,
                EMAIL          VARCHAR(320) NOT NULL,
                FIRSTNAME      VARCHAR(255) NULL,
                LASTNAME       VARCHAR(255) NULL,
                TEMPLATE_FILE  VARCHAR(255) NOT NULL,
                SUBJECT        VARCHAR(500) NULL,
                SOURCE         VARCHAR(40)  NOT NULL,
                MODE           VARCHAR(20)  NOT NULL DEFAULT 'production',
                STATUS         VARCHAR(20)  NOT NULL DEFAULT 'sent',
                ERROR_MESSAGE  TEXT         NULL,
                SENT_AT        DATETIME     NOT NULL,
                INDEX idx_indiv_email (EMAIL),
                INDEX idx_indiv_cust_template (CUSTID, TEMPLATE_FILE),
                INDEX idx_indiv_sent_at (SENT_AT),
                INDEX idx_indiv_source (SOURCE)
            )
            """
        )
    finally:
        cur.close()


def insert_individual_email_send(
    *,
    cust_id: int | None,
    email: str,
    firstname: str | None,
    lastname: str | None,
    template_file: str,
    subject: str | None,
    source: str,
    mode: str,
    status: str,
    error_message: str | None = None,
) -> int:
    """Insert one individual/welcome email send log row. Returns new ID."""
    conn = get_connection()
    cur = conn.cursor()
    try:
        cur.execute(
            """
            INSERT INTO INDIVIDUAL_EMAIL_SENDS
                (CUSTID, EMAIL, FIRSTNAME, LASTNAME, TEMPLATE_FILE, SUBJECT,
                 SOURCE, MODE, STATUS, ERROR_MESSAGE, SENT_AT)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, UTC_TIMESTAMP())
            """,
            (
                cust_id,
                email,
                firstname,
                lastname,
                template_file,
                subject,
                source,
                mode,
                status,
                error_message,
            ),
        )
        return int(cur.lastrowid)
    finally:
        cur.close()


def _welcome_match_clause(welcome_templates: list[str]) -> tuple[str, list]:
    """SQL fragment + params matching a prior successful welcome send."""
    templates = [t for t in welcome_templates if t]
    clauses = ["SOURCE IN %s"]
    params: list = [WELCOME_SOURCES]
    if templates:
        clauses.append("TEMPLATE_FILE IN %s")
        params.append(tuple(templates))
    return "(" + " OR ".join(clauses) + ")", params


def fetch_welcome_status(
    *,
    cust_id: int | None = None,
    email: str | None = None,
    welcome_templates: list[str] | None = None,
) -> dict | None:
    """Return the most recent successful welcome send for this customer/email, if any."""
    if cust_id is None and not (email or "").strip():
        return None
    templates = list(welcome_templates or [])
    if WEBSITE_WELCOME_TEMPLATE not in templates:
        templates.append(WEBSITE_WELCOME_TEMPLATE)
    welcome_sql, welcome_params = _welcome_match_clause(templates)

    where_parts = ["STATUS = 'sent'", welcome_sql]
    params: list = list(welcome_params)
    identity_parts = []
    if cust_id is not None:
        identity_parts.append("CUSTID = %s")
        params.append(cust_id)
    if email and email.strip():
        identity_parts.append("LOWER(EMAIL) = LOWER(%s)")
        params.append(email.strip())
    where_parts.append("(" + " OR ".join(identity_parts) + ")")

    conn = get_connection()
    cur = conn.cursor(DictCursor)
    try:
        cur.execute(
            f"""
            SELECT ID, CUSTID, EMAIL, TEMPLATE_FILE, SUBJECT, SOURCE, MODE, SENT_AT
            FROM INDIVIDUAL_EMAIL_SENDS
            WHERE {" AND ".join(where_parts)}
            ORDER BY SENT_AT DESC
            LIMIT 1
            """,
            params,
        )
        return cur.fetchone()
    finally:
        cur.close()


def has_received_welcome(
    *,
    cust_id: int | None = None,
    email: str | None = None,
    welcome_templates: list[str] | None = None,
) -> bool:
    """True if this customer/email already has a successful welcome send logged."""
    return fetch_welcome_status(
        cust_id=cust_id,
        email=email,
        welcome_templates=welcome_templates,
    ) is not None


def fetch_individual_email_sends(
    *,
    mode_filter: str | None = None,
    source_filter: str | None = None,
    status_filter: str | None = None,
    search: str | None = None,
    limit: int = 200,
    offset: int = 0,
) -> tuple[list[dict], int]:
    """Return paginated individual email send rows (most recent first) and total count."""
    where_parts: list[str] = []
    params: list = []
    if mode_filter:
        where_parts.append("MODE = %s")
        params.append(mode_filter)
    if source_filter:
        where_parts.append("SOURCE = %s")
        params.append(source_filter)
    if status_filter:
        where_parts.append("STATUS = %s")
        params.append(status_filter)
    if search and search.strip():
        term = f"%{search.strip()}%"
        where_parts.append(
            "(EMAIL LIKE %s OR FIRSTNAME LIKE %s OR LASTNAME LIKE %s OR SUBJECT LIKE %s OR TEMPLATE_FILE LIKE %s)"
        )
        params.extend([term, term, term, term, term])

    where_sql = ("WHERE " + " AND ".join(where_parts)) if where_parts else ""
    normalized_limit = max(1, min(int(limit), 500))
    normalized_offset = max(0, int(offset))

    conn = get_connection()
    count_cur = conn.cursor()
    try:
        count_cur.execute(
            f"SELECT COUNT(*) FROM INDIVIDUAL_EMAIL_SENDS {where_sql}",
            params,
        )
        total = int(count_cur.fetchone()[0])
    finally:
        count_cur.close()

    data_cur = conn.cursor(DictCursor)
    try:
        data_cur.execute(
            f"""
            SELECT ID, CUSTID, EMAIL, FIRSTNAME, LASTNAME, TEMPLATE_FILE, SUBJECT,
                   SOURCE, MODE, STATUS, ERROR_MESSAGE, SENT_AT
            FROM INDIVIDUAL_EMAIL_SENDS
            {where_sql}
            ORDER BY SENT_AT DESC, ID DESC
            LIMIT %s OFFSET %s
            """,
            params + [normalized_limit, normalized_offset],
        )
        return data_cur.fetchall(), total
    finally:
        data_cur.close()


# --- Campaign naming ---


def update_campaign_name(send_id: str, name: str | None) -> bool:
    """Set (or clear, when blank) the internal display name for a campaign send."""
    cleaned = (name or "").strip()[:255] or None
    conn = get_connection()
    cur = conn.cursor()
    try:
        cur.execute("SELECT 1 FROM CAMPAIGN_SENDS WHERE SEND_ID = %s", (send_id,))
        if not cur.fetchone():
            return False
        cur.execute(
            "UPDATE CAMPAIGN_SENDS SET CAMPAIGN_NAME = %s WHERE SEND_ID = %s",
            (cleaned, send_id),
        )
        return True
    finally:
        cur.close()


# --- Subscription events (unsubscribe / resubscribe audit trail) ---
#
# CUSTOMERS.IS_SUBSCRIBED only holds the current state. Every change is also
# appended here so the console can show *when* someone unsubscribed and which
# campaign email they clicked. Rows are written by:
#   - the unsubscribe service (SOURCE='email_link', SEND_ID from the link's `c` param)
#   - console edits / bulk edits (SOURCE='console')
#   - CSV imports in "update" mode (SOURCE='import')
#   - scripts/backfill_unsubscribe_events.py (SOURCE='audit_log', SEND_ID inferred)
# EMAIL is copied in so history survives a customer row being deleted.

SUBSCRIPTION_ACTIONS = ("unsubscribe", "resubscribe")


def _flag_is_set(value) -> bool:
    """Interpret IS_SUBSCRIBED, which is BINARY(1) (b'1'/b'0') but may arrive as str/int."""
    if isinstance(value, (bytes, bytearray)):
        return value[:1] == b"1"
    return str(value).strip() in ("1", "true", "True")


def ensure_subscription_event_tables():
    conn = get_connection()
    cur = conn.cursor()
    try:
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS SUBSCRIPTION_EVENTS (
                ID             BIGINT       NOT NULL AUTO_INCREMENT PRIMARY KEY,
                CUSTOMER_TABLE VARCHAR(64)  NOT NULL,
                CUSTID         INT          NULL,
                EMAIL          VARCHAR(320) NOT NULL DEFAULT '',
                ACTION         VARCHAR(20)  NOT NULL,
                SOURCE         VARCHAR(20)  NOT NULL,
                SEND_ID        VARCHAR(32)  NULL,
                OCCURRED_AT    DATETIME     NOT NULL,
                KEY idx_sub_events_customer (CUSTOMER_TABLE, CUSTID, ACTION),
                KEY idx_sub_events_send (SEND_ID, ACTION)
            ) ENGINE=InnoDB
            """
        )
    finally:
        cur.close()


def record_subscription_event(
    *,
    customer_table: str,
    custid: int | None,
    email: str,
    action: str,
    source: str,
    send_id: str | None = None,
    occurred_at: datetime | None = None,
) -> None:
    """Append one audit row. Never raises: a logging failure must not block the subscription change."""
    if action not in SUBSCRIPTION_ACTIONS:
        return
    try:
        conn = get_connection()
        cur = conn.cursor()
        try:
            cur.execute(
                """
                INSERT INTO SUBSCRIPTION_EVENTS
                    (CUSTOMER_TABLE, CUSTID, EMAIL, ACTION, SOURCE, SEND_ID, OCCURRED_AT)
                VALUES (%s, %s, %s, %s, %s, %s, COALESCE(%s, UTC_TIMESTAMP()))
                """,
                (
                    _normalize_table(customer_table),
                    custid,
                    (email or "")[:320],
                    action,
                    (source or "unknown")[:20],
                    send_id or None,
                    occurred_at,
                ),
            )
        finally:
            cur.close()
    except Exception as exc:  # pragma: no cover - best effort
        import sys
        print(f"WARNING: could not record subscription event for CUSTID {custid}: {exc}", file=sys.stderr)


def fetch_latest_unsubscribes(customer_table: str, custids: list[int]) -> dict[int, dict]:
    """Return {custid: {OCCURRED_AT, SOURCE, SEND_ID, CAMPAIGN_NAME, CAMPAIGN_FILE}} for each
    customer's most recent unsubscribe event."""
    ids = [int(c) for c in custids if c is not None]
    if not ids:
        return {}
    table = _normalize_table(customer_table)
    placeholders = ", ".join(["%s"] * len(ids))
    conn = get_connection()
    cur = conn.cursor(DictCursor)
    try:
        cur.execute(
            f"""
            SELECT e.CUSTID, e.OCCURRED_AT, e.SOURCE, e.SEND_ID,
                   s.CAMPAIGN_NAME, s.CAMPAIGN_FILE
            FROM SUBSCRIPTION_EVENTS e
            INNER JOIN (
                SELECT MAX(ID) AS max_id
                FROM SUBSCRIPTION_EVENTS
                WHERE CUSTOMER_TABLE = %s AND ACTION = 'unsubscribe' AND CUSTID IN ({placeholders})
                GROUP BY CUSTID
            ) latest ON latest.max_id = e.ID
            LEFT JOIN CAMPAIGN_SENDS s ON s.SEND_ID = e.SEND_ID
            """,
            [table] + ids,
        )
        return {int(r["CUSTID"]): r for r in cur.fetchall()}
    finally:
        cur.close()


def fetch_unsubscribes_for_send(send_id: str) -> list[dict]:
    """Unsubscribes attributed to a campaign send, oldest first."""
    conn = get_connection()
    cur = conn.cursor(DictCursor)
    try:
        cur.execute(
            """
            SELECT ID, CUSTID, EMAIL, SOURCE, OCCURRED_AT
            FROM SUBSCRIPTION_EVENTS
            WHERE SEND_ID = %s AND ACTION = 'unsubscribe'
            ORDER BY OCCURRED_AT ASC, ID ASC
            """,
            (send_id,),
        )
        return list(cur.fetchall())
    finally:
        cur.close()


def fetch_unsubscribe_counts_for_sends(send_ids: list[str]) -> dict[str, int]:
    """{send_id: distinct customers who unsubscribed via that send}."""
    ids = [s for s in send_ids if s]
    if not ids:
        return {}
    placeholders = ", ".join(["%s"] * len(ids))
    conn = get_connection()
    cur = conn.cursor()
    try:
        cur.execute(
            f"""
            SELECT SEND_ID, COUNT(DISTINCT COALESCE(CUSTID, EMAIL))
            FROM SUBSCRIPTION_EVENTS
            WHERE ACTION = 'unsubscribe' AND SEND_ID IN ({placeholders})
            GROUP BY SEND_ID
            """,
            ids,
        )
        return {row[0]: int(row[1]) for row in cur.fetchall()}
    finally:
        cur.close()


# --- Open tracking ---

# Repeat loads this close together are one open (and cap what a replayed URL can write).
OPEN_REPEAT_SECONDS = 10


def record_open(token: str, client_type: str, user_agent: str | None) -> bool:
    """Record a load of a recipient's tracking image. Returns False if nothing was recorded."""
    conn = get_connection()
    cur = conn.cursor()
    try:
        if client_type == "automatic":
            cur.execute(
                "UPDATE CAMPAIGN_SEND_RESULTS SET AUTO_OPENED_AT = UTC_TIMESTAMP() "
                "WHERE OPEN_TOKEN = %s AND AUTO_OPENED_AT IS NULL",
                (token,),
            )
        else:
            cur.execute(
                """
                UPDATE CAMPAIGN_SEND_RESULTS
                SET FIRST_OPENED_AT = COALESCE(FIRST_OPENED_AT, UTC_TIMESTAMP()),
                    LAST_OPENED_AT = UTC_TIMESTAMP(),
                    OPEN_COUNT = OPEN_COUNT + 1
                WHERE OPEN_TOKEN = %s
                  AND (LAST_OPENED_AT IS NULL
                       OR TIMESTAMPDIFF(SECOND, LAST_OPENED_AT, UTC_TIMESTAMP()) >= %s)
                """,
                (token, OPEN_REPEAT_SECONDS),
            )
        if not cur.rowcount:
            return False
        cur.execute(
            """
            INSERT INTO EMAIL_OPEN_EVENTS
                (RESULT_ID, SEND_ID, CUSTID, OPENED_AT, CLIENT_TYPE, USER_AGENT)
            SELECT ID, SEND_ID, CUSTID, UTC_TIMESTAMP(), %s, %s
            FROM CAMPAIGN_SEND_RESULTS WHERE OPEN_TOKEN = %s
            """,
            (client_type, (user_agent or "")[:255] or None, token),
        )
        return True
    finally:
        cur.close()


# Shared aggregates over delivered emails (alias r). "automatic" = only automatic opens.
_OPEN_AGGREGATES = """
    COUNT(*) AS sent,
    COALESCE(SUM(r.FIRST_OPENED_AT IS NOT NULL), 0) AS opened,
    COALESCE(SUM(r.FIRST_OPENED_AT IS NULL AND r.AUTO_OPENED_AT IS NOT NULL), 0) AS automatic
"""


def fetch_open_stats_for_sends(send_ids: list[str]) -> dict[str, dict]:
    """{send_id: {sent, opened, automatic}} for the tracked sends among send_ids."""
    ids = [s for s in send_ids if s]
    if not ids:
        return {}
    placeholders = ", ".join(["%s"] * len(ids))
    conn = get_connection()
    cur = conn.cursor(DictCursor)
    try:
        cur.execute(
            f"""
            SELECT r.SEND_ID, {_OPEN_AGGREGATES}
            FROM CAMPAIGN_SEND_RESULTS r
            JOIN CAMPAIGN_SENDS s ON s.SEND_ID = r.SEND_ID AND s.OPEN_TRACKING = 1
            WHERE r.STATUS = 'sent' AND r.SEND_ID IN ({placeholders})
            GROUP BY r.SEND_ID
            """,
            ids,
        )
        return {
            row["SEND_ID"]: {k: int(row[k]) for k in ("sent", "opened", "automatic")}
            for row in cur.fetchall()
        }
    finally:
        cur.close()


# Archived campaigns are left out of every overall and per-customer open rate.
_NOT_ARCHIVED = "(s.ARCHIVED IS NULL OR s.ARCHIVED = 0)"


def fetch_overall_open_stats() -> dict[str, int]:
    """{sent, opened, automatic, campaigns} across tracked production campaigns that are not archived."""
    conn = get_connection()
    cur = conn.cursor(DictCursor)
    try:
        cur.execute(
            f"""
            SELECT {_OPEN_AGGREGATES}, COUNT(DISTINCT r.SEND_ID) AS campaigns
            FROM CAMPAIGN_SEND_RESULTS r
            JOIN CAMPAIGN_SENDS s ON s.SEND_ID = r.SEND_ID AND s.OPEN_TRACKING = 1
            WHERE s.MODE = 'production' AND r.STATUS = 'sent' AND {_NOT_ARCHIVED}
            """
        )
        return {k: int(v or 0) for k, v in cur.fetchone().items()}
    finally:
        cur.close()


def fetch_open_stats_for_customers(mode: str, custids: list[int]) -> dict[int, dict]:
    """{custid: {sent, opened, automatic, last_opened}} over tracked campaigns in this mode."""
    ids = [int(c) for c in custids if c is not None]
    if not ids:
        return {}
    placeholders = ", ".join(["%s"] * len(ids))
    conn = get_connection()
    cur = conn.cursor(DictCursor)
    try:
        cur.execute(
            f"""
            SELECT r.CUSTID, {_OPEN_AGGREGATES}, MAX(r.LAST_OPENED_AT) AS last_opened
            FROM CAMPAIGN_SEND_RESULTS r
            JOIN CAMPAIGN_SENDS s ON s.SEND_ID = r.SEND_ID AND s.OPEN_TRACKING = 1
            WHERE s.MODE = %s AND {_NOT_ARCHIVED} AND r.STATUS = 'sent' AND r.CUSTID IN ({placeholders})
            GROUP BY r.CUSTID
            """,
            [mode] + ids,
        )
        return {
            int(row["CUSTID"]): {
                "sent": int(row["sent"]),
                "opened": int(row["opened"]),
                "automatic": int(row["automatic"]),
                "last_opened": row["last_opened"],
            }
            for row in cur.fetchall()
        }
    finally:
        cur.close()


def fetch_customer_open_history(mode: str, custid: int, limit: int = 50) -> list[dict]:
    """One row per tracked campaign delivered to this customer, newest first."""
    conn = get_connection()
    cur = conn.cursor(DictCursor)
    try:
        cur.execute(
            f"""
            SELECT r.SEND_ID, s.CAMPAIGN_NAME, s.CAMPAIGN_FILE, r.ATTEMPTED_AT,
                   r.FIRST_OPENED_AT, r.LAST_OPENED_AT, r.OPEN_COUNT, r.AUTO_OPENED_AT
            FROM CAMPAIGN_SEND_RESULTS r
            JOIN CAMPAIGN_SENDS s ON s.SEND_ID = r.SEND_ID AND s.OPEN_TRACKING = 1
            WHERE s.MODE = %s AND {_NOT_ARCHIVED} AND r.STATUS = 'sent' AND r.CUSTID = %s
            ORDER BY r.ATTEMPTED_AT DESC, r.ID DESC
            LIMIT %s
            """,
            (mode, custid, limit),
        )
        return list(cur.fetchall())
    finally:
        cur.close()


def _customer_order_sql(sort: str | None, custid_col: str, mode: str) -> tuple[str, list]:
    """ORDER BY for the customer directory; customers with no tracked emails always go last."""
    expressions = {
        "open_rate_desc": ("AVG(r.FIRST_OPENED_AT IS NOT NULL)", "DESC"),
        "open_rate_asc": ("AVG(r.FIRST_OPENED_AT IS NOT NULL)", "ASC"),
        "last_opened": ("MAX(r.LAST_OPENED_AT)", "DESC"),
    }
    if sort not in expressions:
        return f"ORDER BY {custid_col} DESC", []
    aggregate, direction = expressions[sort]
    value = f"""(
        SELECT {aggregate}
        FROM CAMPAIGN_SEND_RESULTS r
        JOIN CAMPAIGN_SENDS s ON s.SEND_ID = r.SEND_ID AND s.OPEN_TRACKING = 1
        WHERE s.MODE = %s AND {_NOT_ARCHIVED} AND r.STATUS = 'sent' AND r.CUSTID = {custid_col}
    )"""
    return f"ORDER BY {value} IS NULL, {value} {direction}, {custid_col} DESC", [mode, mode]


# --- Bulk CSV import ---
#
# The console talks to a remote MySQL host, so per-row round trips dominate.
# The old per-row import made ~10 sequential round trips per new customer, which
# for a few hundred rows exceeded gunicorn's 30s worker timeout: the worker was
# killed mid-import (leaving a partial import) and the browser got a bare 502.
# This version does a constant number of round trips for inserts.


def import_customers_bulk(
    rows: list[dict],
    *,
    on_duplicate: str = "skip",
    customer_table: str | None = None,
) -> dict:
    """Import pre-validated rows.

    Each row: {row, email, firstname, lastname, company, phone, comments, is_subscribed, tag_names}.
    Emails must already be unique (case-insensitive) within ``rows``.
    Returns {created, updated, skipped_existing_rows, errors}.
    """
    table = _normalize_table(customer_table) if customer_table else get_customer_table_name()
    conn = get_connection()
    cur = conn.cursor()
    created = 0
    updated = 0
    skipped_existing_rows: list[dict] = []
    errors: list[dict] = []
    try:
        cur.execute(f"SELECT CUSTID, LOWER(EMAIL), IS_SUBSCRIBED FROM {table}")
        existing = {r[1]: (int(r[0]), _flag_is_set(r[2])) for r in cur.fetchall() if r[1]}

        tag_ids_by_name: dict[str, int] = {}
        for name in {_normalize_tag_name(t) for r in rows for t in r["tag_names"]}:
            if name:
                tag_ids_by_name[name] = get_or_create_tag(name)

        to_insert = []
        to_update = []
        for r in rows:
            match = existing.get(r["email"].lower())
            if match is None:
                to_insert.append(r)
            elif on_duplicate == "update":
                to_update.append((r, match[0], match[1]))
            else:
                skipped_existing_rows.append({"row": r["row"], "email": r["email"]})

        if to_insert:
            cur.executemany(
                f"""
                INSERT INTO {table}
                (FIRSTNAME, LASTNAME, EMAIL, COMPANY, PHONE, COMMENTS, IS_SUBSCRIBED, UNSUBSCRIBE_TOKEN)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                """,
                [
                    (
                        _blank_to_empty(r["firstname"]),
                        _blank_to_empty(r["lastname"]),
                        r["email"],
                        _blank_to_empty(r["company"]),
                        _blank_to_empty(r["phone"]),
                        _blank_to_empty(r["comments"]),
                        "1" if r["is_subscribed"] else "0",
                        secrets.token_hex(32),
                    )
                    for r in to_insert
                ],
            )
            created = len(to_insert)

        if to_update:
            cur.executemany(
                f"""
                UPDATE {table}
                SET FIRSTNAME = %s, LASTNAME = %s, COMPANY = %s, PHONE = %s,
                    COMMENTS = %s, IS_SUBSCRIBED = %s
                WHERE CUSTID = %s
                """,
                [
                    (
                        _blank_to_empty(r["firstname"]),
                        _blank_to_empty(r["lastname"]),
                        _blank_to_empty(r["company"]),
                        _blank_to_empty(r["phone"]),
                        _blank_to_empty(r["comments"]),
                        "1" if r["is_subscribed"] else "0",
                        custid,
                    )
                    for r, custid, _ in to_update
                ],
            )
            updated = len(to_update)
            for r, custid, was_subscribed in to_update:
                if was_subscribed != bool(r["is_subscribed"]):
                    record_subscription_event(
                        customer_table=table,
                        custid=custid,
                        email=r["email"],
                        action="resubscribe" if r["is_subscribed"] else "unsubscribe",
                        source="import",
                    )

        # Resolve CUSTIDs for inserted rows by email, then replace tags in bulk.
        touched = list(to_insert) + [r for r, _, _ in to_update]
        if touched:
            emails = [r["email"].lower() for r in touched]
            custid_by_email: dict[str, int] = {}
            for i in range(0, len(emails), 500):
                chunk = emails[i:i + 500]
                ph = ", ".join(["%s"] * len(chunk))
                cur.execute(f"SELECT CUSTID, LOWER(EMAIL) FROM {table} WHERE LOWER(EMAIL) IN ({ph})", chunk)
                for cid, em in cur.fetchall():
                    custid_by_email.setdefault(em, int(cid))
            custids = []
            pairs = []
            for r in touched:
                cid = custid_by_email.get(r["email"].lower())
                if cid is None:
                    errors.append({"row": r["row"], "email": r["email"], "message": "Saved but could not apply tags"})
                    continue
                custids.append(cid)
                for t in r["tag_names"]:
                    tid = tag_ids_by_name.get(_normalize_tag_name(t))
                    if tid:
                        pairs.append((table, cid, tid))
            for i in range(0, len(custids), 500):
                chunk = custids[i:i + 500]
                ph = ", ".join(["%s"] * len(chunk))
                cur.execute(
                    f"DELETE FROM customer_tags WHERE customer_table = %s AND custid IN ({ph})",
                    [table] + chunk,
                )
            if pairs:
                cur.executemany(
                    "INSERT IGNORE INTO customer_tags (customer_table, custid, tag_id) VALUES (%s, %s, %s)",
                    pairs,
                )
    finally:
        cur.close()
    return {
        "created": created,
        "updated": updated,
        "skipped_existing_rows": skipped_existing_rows,
        "errors": errors,
    }


# --- Operator accounts (service_users) ---

SERVICE_USERNAME_MAX_LENGTH = 80  # service_users.username is VARCHAR(80)


def ensure_service_user_schema() -> None:
    """Let service_users.password_algo hold the algorithm the console actually uses.

    The column was created as ENUM('bcrypt','argon2'), but the console hashes with
    Werkzeug pbkdf2:sha256 and writes 'pbkdf2_sha256'. Under the server's non-strict
    SQL mode that silently became '' (and under strict mode the insert fails). Add the
    value and relabel existing pbkdf2 rows. No-op once applied.
    """
    conn = get_connection()
    cur = conn.cursor()
    try:
        cur.execute(
            """
            SELECT COLUMN_TYPE FROM information_schema.COLUMNS
            WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'service_users'
              AND COLUMN_NAME = 'password_algo'
            """
        )
        row = cur.fetchone()
        if not row:
            return
        column_type = row[0].decode() if isinstance(row[0], (bytes, bytearray)) else str(row[0])
        if column_type.lower().startswith("enum(") and "'pbkdf2_sha256'" not in column_type:
            cur.execute(
                """
                ALTER TABLE service_users
                MODIFY password_algo ENUM('bcrypt','argon2','pbkdf2_sha256')
                    NOT NULL DEFAULT 'pbkdf2_sha256'
                """
            )
        cur.execute(
            """
            UPDATE service_users SET password_algo = 'pbkdf2_sha256'
            WHERE password_algo = '' AND password_hash LIKE 'pbkdf2:%%'
            """
        )
    finally:
        cur.close()
