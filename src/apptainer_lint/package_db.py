
import json
import re
import sqlite3
import time

from contextlib import contextmanager

from apptainer_lint.cache import get_cache_directory


SCHEMA_VERSION = 2


SCHEMA = """
CREATE TABLE IF NOT EXISTS repository_indexes (
    id INTEGER PRIMARY KEY,
    url TEXT NOT NULL,
    checksum TEXT NOT NULL,
    cached_at INTEGER NOT NULL,

    UNIQUE(url, checksum)
);

CREATE TABLE IF NOT EXISTS packages (
    id INTEGER PRIMARY KEY,
    repository_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    version TEXT,
    metadata TEXT NOT NULL,

    FOREIGN KEY(repository_id)
        REFERENCES repository_indexes(id)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS package_lookup
ON packages(repository_id, name, version);

CREATE TABLE IF NOT EXISTS virtual_packages (
    repository_id INTEGER NOT NULL,
    virtual_name TEXT NOT NULL,
    provider_name TEXT NOT NULL,
    provided_version TEXT NOT NULL DEFAULT '',

    FOREIGN KEY(repository_id)
        REFERENCES repository_indexes(id)
        ON DELETE CASCADE,

    PRIMARY KEY (
        repository_id,
        virtual_name,
        provider_name,
        provided_version
    )
);

CREATE INDEX IF NOT EXISTS virtual_lookup
ON virtual_packages(repository_id, virtual_name);
"""


@contextmanager
def connect():

    path = (
        get_cache_directory()
        / f"packages-v{SCHEMA_VERSION}.sqlite3"
    )

    connection = sqlite3.connect(
        path,
        timeout=60
    )

    try:

        connection.execute(
            "PRAGMA foreign_keys = ON"
        )

        connection.executescript(SCHEMA)

        yield connection

        connection.commit()

    except Exception:

        connection.rollback()

        raise

    finally:

        connection.close()


# =========================================================
# Repository lookup
# =========================================================

def get_repository_id(url, checksum):

    with connect() as connection:

        row = connection.execute(
            """
            SELECT id
            FROM repository_indexes
            WHERE url = ? AND checksum = ?
            """,
            (url, checksum)
        ).fetchone()

        return row[0] if row else None


# =========================================================
# Virtual package extraction
# =========================================================

def extract_virtual_packages(packages):

    pattern = re.compile(
        r"^([a-z0-9][a-z0-9+.-]*)"
        r"(?:\s*\(=\s*([^)]+)\))?$"
    )

    for name, entries in packages.items():

        for entry in entries:

            provides = entry.get("Provides", "")

            for expression in provides.split(","):

                match = pattern.fullmatch(
                    expression.strip()
                )

                if not match:
                    continue

                virtual_name = match.group(1)

                version = (
                    match.group(2) or ""
                ).strip()

                yield (
                    virtual_name,
                    name,
                    version
                )


# =========================================================
# Store repository metadata
# =========================================================

def save_index(url, checksum, packages):

    with connect() as connection:

        cursor = connection.execute(
            """
            INSERT OR IGNORE INTO repository_indexes (
                url,
                checksum,
                cached_at
            )
            VALUES (?, ?, ?)
            """,
            (
                url,
                checksum,
                int(time.time())
            )
        )

        # Another worker may have already saved it.
        if cursor.rowcount == 0:

            row = connection.execute(
                """
                SELECT id
                FROM repository_indexes
                WHERE url = ? AND checksum = ?
                """,
                (url, checksum)
            ).fetchone()

            return row[0]

        repository_id = cursor.lastrowid

        # Store actual package records.
        rows = (
            (
                repository_id,
                name,
                entry.get("Version"),
                json.dumps(
                    entry,
                    separators=(",", ":")
                )
            )
            for name, entries in packages.items()
            for entry in entries
        )

        connection.executemany(
            """
            INSERT INTO packages (
                repository_id,
                name,
                version,
                metadata
            )
            VALUES (?, ?, ?, ?)
            """,
            rows
        )

        # Store virtual package providers.
        virtual_rows = (
            (
                repository_id,
                virtual_name,
                provider_name,
                provided_version
            )
            for (
                virtual_name,
                provider_name,
                provided_version
            ) in extract_virtual_packages(packages)
        )

        connection.executemany(
            """
            INSERT OR IGNORE INTO virtual_packages (
                repository_id,
                virtual_name,
                provider_name,
                provided_version
            )
            VALUES (?, ?, ?, ?)
            """,
            virtual_rows
        )

        return repository_id


# =========================================================
# Direct package lookup
# =========================================================

def package_exists(
    connection,
    name,
    repository_ids,
    version=None
):

    if not repository_ids:
        return False

    repository_ids = tuple(repository_ids)

    placeholders = ",".join(
        "?" for _ in repository_ids
    )

    query = f"""
        SELECT 1
        FROM packages
        WHERE repository_id IN ({placeholders})
        AND name = ?
    """

    parameters = (*repository_ids, name)

    if version is not None:

        query += " AND version = ?"

        parameters += (version,)

    query += " LIMIT 1"

    return connection.execute(
        query,
        parameters
    ).fetchone() is not None


# =========================================================
# Direct virtual package lookup
# =========================================================

def virtual_package_exists(
    connection,
    name,
    repository_ids,
    version=None
):

    if not repository_ids:
        return False

    repository_ids = tuple(repository_ids)

    placeholders = ",".join(
        "?" for _ in repository_ids
    )

    query = f"""
        SELECT 1
        FROM virtual_packages
        WHERE repository_id IN ({placeholders})
        AND virtual_name = ?
    """

    parameters = (*repository_ids, name)

    if version is not None:

        query += " AND provided_version = ?"

        parameters += (version,)

    query += " LIMIT 1"

    return connection.execute(
        query,
        parameters
    ).fetchone() is not None


# =========================================================
# Retrieve available versions
# =========================================================

def get_package_versions(
    connection,
    name,
    repository_ids
):

    if not repository_ids:
        return []

    repository_ids = tuple(repository_ids)

    placeholders = ",".join(
        "?" for _ in repository_ids
    )

    rows = connection.execute(
        f"""
        SELECT DISTINCT version
        FROM packages
        WHERE repository_id IN ({placeholders})
        AND name = ?
        AND version IS NOT NULL
        ORDER BY version
        """,
        (*repository_ids, name)
    )

    return [row[0] for row in rows]


# =========================================================
# Retrieve package metadata for future dependency analysis
# =========================================================

def get_package_metadata(
    connection,
    name,
    repository_ids
):

    if not repository_ids:
        return []

    repository_ids = tuple(repository_ids)

    placeholders = ",".join(
        "?" for _ in repository_ids
    )

    rows = connection.execute(
        f"""
        SELECT metadata
        FROM packages
        WHERE repository_id IN ({placeholders})
        AND name = ?
        """,
        (*repository_ids, name)
    )

    return [
        json.loads(row[0])
        for row in rows
    ]


# =========================================================
# Legacy dictionary lookup
# =========================================================

def load_index(url, checksum):

    with connect() as connection:

        row = connection.execute(
            """
            SELECT id
            FROM repository_indexes
            WHERE url = ? AND checksum = ?
            """,
            (url, checksum)
        ).fetchone()

        if row is None:
            return None

        rows = connection.execute(
            """
            SELECT name, metadata
            FROM packages
            WHERE repository_id = ?
            """,
            (row[0],)
        )

        packages = {}

        for name, metadata in rows:

            packages.setdefault(
                name, []
            ).append(json.loads(metadata))

        return packages


# =========================================================
# Cache management
# =========================================================

def clear_package_cache():

    with connect() as connection:

        connection.execute(
            "DELETE FROM repository_indexes"
        )
