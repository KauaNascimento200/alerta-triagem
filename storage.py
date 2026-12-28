import sqlite3
from contextlib import closing
from pathlib import Path

from triagem import Alert, parse_timestamp, utc_string


class Store:
    def __init__(self, path: Path):
        self.path = path
        with closing(self.connect()) as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    service TEXT NOT NULL,
                    alert TEXT NOT NULL,
                    severity TEXT NOT NULL CHECK (severity IN ('info','warning','error','critical')),
                    host TEXT NOT NULL
                )
                """
            )
            connection.commit()

    def connect(self):
        connection = sqlite3.connect(self.path, timeout=5)
        connection.row_factory = sqlite3.Row
        return connection

    @staticmethod
    def values(event):
        return (
            utc_string(event.timestamp),
            event.service,
            event.alert,
            event.severity,
            event.host,
        )

    @staticmethod
    def as_alert(row):
        return Alert(
            parse_timestamp(row["timestamp"]),
            row["service"],
            row["alert"],
            row["severity"],
            row["host"],
        )

    def all(self):
        with closing(self.connect()) as connection:
            return connection.execute("SELECT * FROM alerts ORDER BY id DESC").fetchall()

    def get(self, identifier):
        with closing(self.connect()) as connection:
            return connection.execute(
                "SELECT * FROM alerts WHERE id=?", (identifier,)
            ).fetchone()

    def create(self, event):
        with closing(self.connect()) as connection, connection:
            cursor = connection.execute(
                "INSERT INTO alerts(timestamp,service,alert,severity,host) VALUES(?,?,?,?,?)",
                self.values(event),
            )
            return cursor.lastrowid

    def update(self, identifier, event):
        with closing(self.connect()) as connection, connection:
            cursor = connection.execute(
                "UPDATE alerts SET timestamp=?,service=?,alert=?,severity=?,host=? WHERE id=?",
                (*self.values(event), identifier),
            )
            return cursor.rowcount == 1

    def delete(self, identifier):
        with closing(self.connect()) as connection, connection:
            cursor = connection.execute("DELETE FROM alerts WHERE id=?", (identifier,))
            return cursor.rowcount == 1

    def import_all(self, events, empty_only=False):
        with closing(self.connect()) as connection, connection:
            connection.execute("BEGIN IMMEDIATE")
            if empty_only and connection.execute("SELECT 1 FROM alerts LIMIT 1").fetchone():
                return False
            connection.executemany(
                "INSERT INTO alerts(timestamp,service,alert,severity,host) VALUES(?,?,?,?,?)",
                [self.values(event) for event in events],
            )
            return True
