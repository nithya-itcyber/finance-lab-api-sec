from contextlib import contextmanager
import pymysql
import config


def get_connection(db_user=None, db_password=None, db_host=None, db_port=None, db_name=None):
    return pymysql.connect(
        host=db_host or config.DB_HOST,
        port=db_port or config.DB_PORT,
        user=db_user or config.DB_USER,
        password=db_password or config.DB_PASSWORD,
        database=db_name or config.DB_NAME,
        cursorclass=pymysql.cursors.DictCursor,
        autocommit=False,
    )


def lire(sql, params=None, **conn_kwargs):
    conn = get_connection(**conn_kwargs)
    try:
        with conn.cursor() as cur:
            cur.execute(sql, params or ())
            return cur.fetchall()
    finally:
        conn.close()


def ecrire(sql, params=None, **conn_kwargs):
    conn = get_connection(**conn_kwargs)
    try:
        with conn.cursor() as cur:
            cur.execute(sql, params or ())
            last_id = cur.lastrowid
        conn.commit()
        return last_id
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


@contextmanager
def transaction(**conn_kwargs):
    conn = get_connection(**conn_kwargs)
    try:
        with conn.cursor() as cur:
            yield cur
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()
