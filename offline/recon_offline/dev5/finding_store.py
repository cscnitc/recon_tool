"""Disk-backed indexes for joining report observations in host order."""
from itertools import groupby
import json
import sqlite3

from recon_offline.dev1.stages import STAGE_FILES
from recon_offline.dev3.artifacts import ip_literal
from recon_offline.dev3.scope import normalized_name
from recon_offline.dev4.analysis import report_observations

STAGE_NAMES = tuple(STAGE_FILES)

SCHEMA = """
CREATE TABLE observations (
  id INTEGER PRIMARY KEY, stage INTEGER NOT NULL, host TEXT NOT NULL,
  address TEXT, ip_only INTEGER NOT NULL, body TEXT NOT NULL,
  joined INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX observations_by_host ON observations(host, id);
CREATE TABLE aliases (alias TEXT NOT NULL, owner TEXT NOT NULL, PRIMARY KEY (alias, owner)) WITHOUT ROWID;
CREATE TABLE addresses (address TEXT NOT NULL, owner TEXT NOT NULL, PRIMARY KEY (address, owner)) WITHOUT ROWID;
CREATE TABLE entities (id TEXT PRIMARY KEY, body TEXT NOT NULL) WITHOUT ROWID;
"""


class FindingStore:
    def __init__(self, path):
        self.db = sqlite3.connect(path)
        try:
            self.db.executescript("PRAGMA cache_size = -2048; PRAGMA temp_store = FILE;" + SCHEMA)
        except sqlite3.Error:
            self.db.close()
            raise

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.db.close()

    def add(self, stage, rows):
        stage_index = STAGE_NAMES.index(stage)

        def observations():
            for row in rows:
                host = normalized_name(row["host"])
                if stage == "passive_recon":
                    self.db.executemany("INSERT OR IGNORE INTO aliases VALUES (?, ?)",
                                        ((normalized_name(alias), host) for alias in row.get("aliases", [])))
                    self.db.executemany("INSERT OR IGNORE INTO addresses VALUES (?, ?)",
                                        ((normalized_name(ip), host) for ip in row["ips"]))
                literal = ip_literal(host) if stage == "active_recon" else False
                address = None
                if stage == "active_recon" and (row["ip"] or literal):
                    address = normalized_name(row["ip"] or host)
                if stage == "api_analysis":
                    row = report_observations(row, host)
                yield stage_index, host, address, int(literal), json.dumps(row)
        self.db.executemany("INSERT INTO observations(stage,host,address,ip_only,body) VALUES (?,?,?,?,?)",
                            observations())

    def resolve(self, diagnostics):
        self.db.executescript("""
            CREATE TABLE canonical_aliases AS
              SELECT candidate.alias, candidate.owner FROM (
                SELECT alias, min(owner) AS owner FROM aliases GROUP BY alias HAVING count(*) = 1
              ) AS candidate
              WHERE NOT EXISTS (SELECT 1 FROM aliases AS chain WHERE chain.alias = candidate.owner);
            CREATE UNIQUE INDEX canonical_alias_key ON canonical_aliases(alias);
            INSERT OR IGNORE INTO addresses
              SELECT address, coalesce(owner, host) FROM observations
              LEFT JOIN canonical_aliases ON alias = host
              WHERE stage = 1 AND ip_only = 0 AND address IS NOT NULL;
            INSERT OR IGNORE INTO addresses
              SELECT addresses.address, canonical_aliases.owner FROM addresses
              JOIN canonical_aliases ON addresses.owner = canonical_aliases.alias;
            DELETE FROM addresses WHERE owner IN (SELECT alias FROM canonical_aliases);
            UPDATE observations SET host = (SELECT owner FROM canonical_aliases WHERE alias = host)
              WHERE host IN (SELECT alias FROM canonical_aliases);
            CREATE TABLE address_owners AS
              SELECT address, min(owner) AS owner, count(*) AS owner_count FROM addresses GROUP BY address;
            CREATE UNIQUE INDEX address_owner_key ON address_owners(address);
        """)
        # Preserve the original rule that an earlier observation for the exact
        # host takes priority over an IP association.
        for row_id, host, address in self.db.execute(
            "SELECT id, host, address FROM observations WHERE stage = 1 ORDER BY id"
        ):
            if not ip_literal(host) or self.db.execute(
                "SELECT 1 FROM observations WHERE host = ? AND id < ? LIMIT 1", (host, row_id)
            ).fetchone():
                continue
            association = self.db.execute(
                "SELECT owner, owner_count FROM address_owners WHERE address = ?", (address or host,)
            ).fetchone()
            if association is None:
                continue
            owner, count = association
            if count == 1:
                self.db.execute("UPDATE observations SET host = ?, joined = 1 WHERE id = ?", (owner, row_id))
            else:
                diagnostics.append(f"{STAGE_FILES['active_recon']}: ambiguous IP for {host}")

    def groups(self):
        query = self.db.execute("SELECT host, stage, body, joined FROM observations ORDER BY host, id")
        for host, rows in groupby(query, key=lambda row: row[0]):
            yield host, ((STAGE_NAMES[stage], json.loads(body), joined) for _, stage, body, joined in rows)

    def save_entities(self, entities):
        self.db.executemany("INSERT INTO entities VALUES (?, ?)", (
            (key, json.dumps(value, indent=2, sort_keys=True) if value else "{}")
            for key, value in entities.items()
        ))

    def entities(self):
        return self.db.execute("SELECT id, body FROM entities ORDER BY id")
