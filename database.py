"""Database layer supporting MySQL (primary per project report) with automatic SQLite fallback."""
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple
import sqlite3

from config import DB_BACKEND, MYSQL_CONFIG, SQLITE_PATH


class DatabaseManager:
    """Unified interface for url_data storage across MySQL and SQLite."""

    def __init__(self) -> None:
        self.engine: str = "sqlite"
        self._mysql_module: Any = None
        self._init_engine()
        self.init_schema()

    def _try_mysql_module(self):
        for name in ("mysql.connector", "pymysql"):
            try:
                if name == "mysql.connector":
                    import mysql.connector  # type: ignore
                    return ("mysql.connector", mysql.connector)
                import pymysql  # type: ignore
                return ("pymysql", pymysql)
            except ImportError:
                continue
        return None

    def _connect_mysql(self, include_db: bool = True):
        mod_name, mod = self._mysql_module
        kwargs = {
            "host": MYSQL_CONFIG["host"],
            "port": MYSQL_CONFIG["port"],
            "user": MYSQL_CONFIG["user"],
            "password": MYSQL_CONFIG["password"],
        }
        if include_db:
            kwargs["database"] = MYSQL_CONFIG["database"]
        if mod_name == "pymysql":
            kwargs["autocommit"] = False
            kwargs["cursorclass"] = mod.cursors.DictCursor
        return mod.connect(**kwargs)

    def _init_engine(self) -> None:
        if DB_BACKEND == "sqlite":
            self.engine = "sqlite"
            return

        found = self._try_mysql_module()
        if found is None:
            if DB_BACKEND == "mysql":
                raise RuntimeError(
                    "DB_BACKEND=mysql requested, but neither mysql-connector-python nor pymysql is installed."
                )
            self.engine = "sqlite"
            return

        self._mysql_module = found
        try:
            conn = self._connect_mysql(include_db=False)
            cur = conn.cursor()
            cur.execute(
                f"CREATE DATABASE IF NOT EXISTS `{MYSQL_CONFIG['database']}` "
                "CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci"
            )
            conn.commit()
            cur.close()
            conn.close()
            self.engine = "mysql"
        except Exception as exc:
            if DB_BACKEND == "mysql":
                raise RuntimeError(f"Failed to connect to MySQL: {exc}") from exc
            self.engine = "sqlite"

    def _connect_sqlite(self) -> sqlite3.Connection:
        SQLITE_PATH.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(SQLITE_PATH), timeout=10)
        conn.row_factory = sqlite3.Row
        return conn

    def _placeholder(self) -> str:
        return "%s" if self.engine == "mysql" else "?"

    def init_schema(self) -> None:
        if self.engine == "mysql":
            conn = self._connect_mysql(include_db=True)
            cur = conn.cursor()
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS url_data (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    url VARCHAR(2048) NOT NULL,
                    result VARCHAR(20) NOT NULL,
                    risk_score DECIMAL(5,2) NOT NULL DEFAULT 0.00,
                    confidence DECIMAL(5,2) NOT NULL DEFAULT 0.00,
                    risk_level VARCHAR(20) NOT NULL DEFAULT 'Low Risk',
                    ml_probability DECIMAL(5,2) NOT NULL DEFAULT 0.00,
                    source VARCHAR(20) NOT NULL DEFAULT 'url',
                    timestamp DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    INDEX idx_result (result),
                    INDEX idx_timestamp (timestamp)
                )
                """
            )
            conn.commit()
            cur.close()
            conn.close()
        else:
            conn = self._connect_sqlite()
            cur = conn.cursor()
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS url_data (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    url TEXT NOT NULL,
                    result TEXT NOT NULL,
                    risk_score REAL NOT NULL DEFAULT 0.0,
                    confidence REAL NOT NULL DEFAULT 0.0,
                    risk_level TEXT NOT NULL DEFAULT 'Low Risk',
                    ml_probability REAL NOT NULL DEFAULT 0.0,
                    source TEXT NOT NULL DEFAULT 'url',
                    timestamp TEXT NOT NULL
                )
                """
            )
            cur.execute("CREATE INDEX IF NOT EXISTS idx_url_result ON url_data(result)")
            cur.execute("CREATE INDEX IF NOT EXISTS idx_url_timestamp ON url_data(timestamp)")
            conn.commit()
            conn.close()

    def _normalize_row(self, row: Any) -> Dict[str, Any]:
        d = dict(row)
        ts = d.get("timestamp")
        if isinstance(ts, datetime):
            d["timestamp"] = ts.strftime("%Y-%m-%d %H:%M:%S")
        d["risk_score"] = round(float(d.get("risk_score") or 0), 2)
        d["confidence"] = round(float(d.get("confidence") or 0), 2)
        d["ml_probability"] = round(float(d.get("ml_probability") or 0), 2)
        return d

    def insert_record(
        self,
        url: str,
        result: str,
        risk_score: float = 0.0,
        confidence: float = 0.0,
        risk_level: str = "Low Risk",
        ml_probability: float = 0.0,
        source: str = "url",
    ) -> int:
        ph = self._placeholder()
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        query = (
            f"INSERT INTO url_data (url, result, risk_score, confidence, risk_level, ml_probability, source, timestamp) "
            f"VALUES ({ph}, {ph}, {ph}, {ph}, {ph}, {ph}, {ph}, {ph})"
        )
        params = (
            url[:2048],
            result,
            round(float(risk_score), 2),
            round(float(confidence), 2),
            risk_level,
            round(float(ml_probability), 2),
            source,
            now_str,
        )
        if self.engine == "mysql":
            conn = self._connect_mysql(include_db=True)
            cur = conn.cursor()
            cur.execute(query, params)
            conn.commit()
            last_id = cur.lastrowid
            cur.close()
            conn.close()
            return int(last_id)

        conn = self._connect_sqlite()
        cur = conn.cursor()
        cur.execute(query, params)
        conn.commit()
        last_id = cur.lastrowid
        conn.close()
        return int(last_id)

    def get_history(
        self,
        limit: int = 50,
        search: str = "",
        result_filter: str = "",
    ) -> List[Dict[str, Any]]:
        ph = self._placeholder()
        clauses: List[str] = []
        params: List[Any] = []

        if search:
            clauses.append(f"LOWER(url) LIKE {ph}")
            params.append(f"%{search.lower()}%")

        if result_filter and result_filter.lower() in ("safe", "phishing"):
            clauses.append(f"LOWER(result) = {ph}")
            params.append(result_filter.lower())

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        query = (
            f"SELECT id, url, result, risk_score, confidence, risk_level, ml_probability, source, timestamp "
            f"FROM url_data {where_sql} ORDER BY id DESC LIMIT {int(limit)}"
        )

        if self.engine == "mysql":
            conn = self._connect_mysql(include_db=True)
            mod_name, _ = self._mysql_module
            cur = conn.cursor(dictionary=True) if mod_name == "mysql.connector" else conn.cursor()
            cur.execute(query, tuple(params))
            rows = cur.fetchall()
            cur.close()
            conn.close()
            return [self._normalize_row(r) for r in rows]

        conn = self._connect_sqlite()
        cur = conn.cursor()
        cur.execute(query, tuple(params))
        rows = cur.fetchall()
        conn.close()
        return [self._normalize_row(r) for r in rows]

    def delete_record(self, record_id: int) -> bool:
        ph = self._placeholder()
        query = f"DELETE FROM url_data WHERE id = {ph}"
        if self.engine == "mysql":
            conn = self._connect_mysql(include_db=True)
            cur = conn.cursor()
            cur.execute(query, (record_id,))
            conn.commit()
            deleted = cur.rowcount > 0
            cur.close()
            conn.close()
            return deleted

        conn = self._connect_sqlite()
        cur = conn.cursor()
        cur.execute(query, (record_id,))
        conn.commit()
        deleted = cur.rowcount > 0
        conn.close()
        return deleted

    def clear_history(self) -> int:
        query = "DELETE FROM url_data"
        if self.engine == "mysql":
            conn = self._connect_mysql(include_db=True)
            cur = conn.cursor()
            cur.execute(query)
            conn.commit()
            count = cur.rowcount
            cur.close()
            conn.close()
            return int(count)

        conn = self._connect_sqlite()
        cur = conn.cursor()
        cur.execute(query)
        conn.commit()
        count = cur.rowcount
        conn.close()
        return int(count)

    def get_stats(self) -> Dict[str, Any]:
        if self.engine == "mysql":
            conn = self._connect_mysql(include_db=True)
            mod_name, _ = self._mysql_module
            cur = conn.cursor(dictionary=True) if mod_name == "mysql.connector" else conn.cursor()
            cur.execute(
                """
                SELECT
                    COUNT(*) AS total,
                    SUM(CASE WHEN LOWER(result) = 'safe' THEN 1 ELSE 0 END) AS safe_count,
                    SUM(CASE WHEN LOWER(result) = 'phishing' THEN 1 ELSE 0 END) AS phishing_count,
                    AVG(risk_score) AS avg_risk_score
                FROM url_data
                """
            )
            row = cur.fetchone() or {}
            cur.close()
            conn.close()
        else:
            conn = self._connect_sqlite()
            cur = conn.cursor()
            cur.execute(
                """
                SELECT
                    COUNT(*) AS total,
                    SUM(CASE WHEN LOWER(result) = 'safe' THEN 1 ELSE 0 END) AS safe_count,
                    SUM(CASE WHEN LOWER(result) = 'phishing' THEN 1 ELSE 0 END) AS phishing_count,
                    AVG(risk_score) AS avg_risk_score
                FROM url_data
                """
            )
            row = dict(cur.fetchone() or {})
            conn.close()

        total = int(row.get("total") or 0)
        safe_count = int(row.get("safe_count") or 0)
        phishing_count = int(row.get("phishing_count") or 0)
        avg_risk = round(float(row.get("avg_risk_score") or 0.0), 1)
        return {
            "total": total,
            "safe_count": safe_count,
            "phishing_count": phishing_count,
            "safe_rate": round((safe_count / total) * 100, 1) if total else 0.0,
            "phishing_rate": round((phishing_count / total) * 100, 1) if total else 0.0,
            "avg_risk_score": avg_risk,
            "db_engine": "MySQL" if self.engine == "mysql" else "SQLite (MySQL-ready)",
        }

    def seed_if_empty(self, records: List[Tuple[str, str, float, float, str, float]]) -> None:
        if self.get_stats()["total"] == 0:
            for url, result, risk_score, confidence, risk_level, ml_prob in records:
                self.insert_record(url, result, risk_score, confidence, risk_level, ml_prob, source="sample")
