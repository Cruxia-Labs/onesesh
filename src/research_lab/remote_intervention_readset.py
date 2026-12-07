"""One-operation, bounded SQL observation capture for optimistic preparation.

This is not a cache or durable authorization. The closed director supplies the
queries. Every captured SELECT, including an empty result, is repeated under
the committing transaction. No caller-provided digest can instantiate a proof.
"""
from __future__ import annotations

import json
import hashlib

from .contracts import canonical_json, digest, require

MAX_QUERIES = 4096
MAX_CALLS = 250000
MAX_QUERY_ROWS = 8192
MAX_ROWS = 65536
MAX_QUERY_BYTES = 16 * 1024 * 1024
MAX_BYTES = 128 * 1024 * 1024


class _Rows:
    def __init__(self, rows, description):
        self._rows, self._position, self.description = rows, 0, description

    def fetchone(self):
        if self._position == len(self._rows):
            return None
        value = self._rows[self._position]
        self._position += 1
        return value

    def fetchmany(self, size=1):
        require(type(size) is int and size >= 0, "Invalid bounded read size")
        end = min(self._position + size, len(self._rows))
        values = self._rows[self._position:end]
        self._position = end
        return values

    def fetchall(self):
        return self.fetchmany(len(self._rows))

    def __iter__(self):
        return self

    def __next__(self):
        value = self.fetchone()
        if value is None:
            raise StopIteration
        return value


class ReadSet:
    """Private live capture; accepted only from this operation's actual reads."""

    def __init__(self, connection):
        self._connection = connection
        self._entries = {}
        self._calls = self._rows = self._bytes = 0
        self._sealed = self._verified = self._invalid = False

    def __enter__(self):
        require(not self._sealed and not self._invalid and self._connection is not None, "Read capture was already closed")
        return self

    def __exit__(self, exc_type, exc, traceback):
        self._connection = None
        self._invalid |= exc_type is not None
        self._sealed = not self._invalid

    @staticmethod
    def _read(connection, sql, parameters):
        cursor = connection.execute(sql, parameters)
        require(cursor.description is not None, "Read capture accepts SELECT results only")
        columns = [item[0] for item in cursor.description]
        prefix = b'{"columns":' + canonical_json(columns) + b',"rows":['
        hashed = hashlib.sha256(prefix)
        rows, size = [], len(prefix) + 2
        require(size <= MAX_QUERY_BYTES, "Read query exceeds byte bound")
        while True:
            row = cursor.fetchone()
            if row is None:
                break
            require(len(rows) < MAX_QUERY_ROWS, "Read query exceeds row bound")
            raw = canonical_json(list(row))
            separator = b"," if rows else b""
            size += len(separator) + len(raw)
            require(size <= MAX_QUERY_BYTES, "Read query exceeds byte bound")
            hashed.update(separator); hashed.update(raw)
            rows.append(row)
        hashed.update(b"]}")
        return rows, cursor.description, dict(row_count=len(rows), bytes=size, sha256=hashed.hexdigest())

    def execute(self, sql, parameters=()):
        try:
            return self._execute(sql, parameters)
        except BaseException:
            self._invalid = True
            raise

    def _execute(self, sql, parameters):
        require(not self._sealed and not self._invalid and self._connection is not None, "Read capture is not active")
        require(type(sql) is str and 0 < len(sql) <= 16384 and sql.lstrip().upper().startswith("SELECT ")
                and ";" not in sql, "Only fixed single SELECT statements may be captured")
        require(type(parameters) in {tuple, list} and len(parameters) <= 1024,
                "Bounded positional query parameters required")
        parameters = tuple(json.loads(canonical_json(list(parameters))))
        key = digest(dict(sql=sql, parameters=list(parameters)))
        self._calls += 1
        require(self._calls <= MAX_CALLS and (key in self._entries or len(self._entries) < MAX_QUERIES),
                "Read set query bound exceeded")
        rows, description, observed = self._read(self._connection, sql, parameters)
        if key in self._entries:
            require(self._entries[key]["observed"] == observed, "Repeated read changed within captured operation")
        else:
            self._rows += observed["row_count"]
            self._bytes += observed["bytes"]
            require(self._rows <= MAX_ROWS and self._bytes <= MAX_BYTES, "Complete read set exceeds bound")
            self._entries[key] = dict(sql=sql, parameters=parameters, observed=observed)
        return _Rows(rows, description)

    def summary(self):
        require(self._sealed and not self._invalid, "Read capture has not closed successfully")
        return dict(schema_version=1, queries=len(self._entries), rows=self._rows,
                    bytes=self._bytes, calls=self._calls, sha256=digest(self._entries))

    def verify_current(self, connection):
        require(self._sealed and not self._invalid and not self._verified and connection.in_transaction,
                "Fresh closed read set and committing transaction required")
        try:
            for item in self._entries.values():
                _, _, current = self._read(connection, item["sql"], item["parameters"])
                require(current == item["observed"], "Captured coordinator observations changed before commit")
        except BaseException:
            self._invalid = True
            raise
        self._verified = True
