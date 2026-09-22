"""SQLite persistence layer. All database access goes through this module."""

import sqlite3
import os
from datetime import datetime


DB_PATH = os.path.join(
    os.path.dirname(__file__),
    "..",
    "data",
    "scans.db"
)


SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    scan_id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_name TEXT NOT NULL,
    scan_date TEXT NOT NULL,
    ecosystem TEXT,
    total_components INTEGER DEFAULT 0,
    total_vulns INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS components (
    component_id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    package_name TEXT NOT NULL,
    version TEXT,
    ecosystem TEXT,
    purl TEXT,
    is_direct INTEGER DEFAULT 1,
    FOREIGN KEY (scan_id) REFERENCES scans(scan_id)
);

CREATE TABLE IF NOT EXISTS vulnerabilities (
    vuln_id INTEGER PRIMARY KEY AUTOINCREMENT,
    component_id INTEGER NOT NULL,
    cve_id TEXT,
    osv_id TEXT,
    summary TEXT,
    cvss_score REAL,
    cvss_vector TEXT,
    epss_score REAL,
    severity TEXT,
    fix_version TEXT,
    risk_score REAL,
    vex_status TEXT DEFAULT 'under_investigation',
    FOREIGN KEY (component_id) REFERENCES components(component_id)
);

CREATE INDEX IF NOT EXISTS idx_comp_scan
ON components(scan_id);

CREATE INDEX IF NOT EXISTS idx_vuln_comp
ON vulnerabilities(component_id);
"""


def get_connection():
    """Open a connection with row access by column name."""

    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)

    conn = sqlite3.connect(DB_PATH)

    conn.row_factory = sqlite3.Row

    conn.execute("PRAGMA foreign_keys = ON")

    return conn


def init_db():
    """Create tables if they do not exist. Safe to call repeatedly."""

    with get_connection() as conn:
        conn.executescript(SCHEMA)


def create_scan(project_name, ecosystem):
    """Insert a new scan row and return its scan_id."""

    with get_connection() as conn:
        cur = conn.execute(
            """
            INSERT INTO scans
            (project_name, scan_date, ecosystem)
            VALUES (?, ?, ?)
            """,
            (
                project_name,
                datetime.utcnow().isoformat(timespec="seconds"),
                ecosystem,
            ),
        )

        return cur.lastrowid


def insert_component(scan_id, pkg):
    """Insert one component dict and return its component_id."""

    with get_connection() as conn:
        cur = conn.execute(
            """
            INSERT INTO components
            (scan_id, package_name, version, ecosystem, purl, is_direct)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                scan_id,
                pkg["name"],
                pkg["version"],
                pkg["ecosystem"],
                pkg.get("purl"),
                1 if pkg.get("is_direct", True) else 0,
            ),
        )

        return cur.lastrowid


def insert_vulnerability(component_id, vuln):
    """Insert one vulnerability associated with a component."""

    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO vulnerabilities
            (component_id, cve_id, osv_id, summary, cvss_score,
             cvss_vector, fix_version)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                component_id,
                vuln.get("cve_id"),
                vuln.get("osv_id"),
                vuln.get("summary"),
                vuln.get("cvss_score"),
                vuln.get("cvss_vector"),
                vuln.get("fix_version"),
            ),
        )


def update_scan_totals(scan_id):
    """Update component and vulnerability totals for a scan."""

    with get_connection() as conn:

        comps = conn.execute(
            """
            SELECT COUNT(*)
            FROM components
            WHERE scan_id = ?
            """,
            (scan_id,),
        ).fetchone()[0]

        vulns = conn.execute(
            """
            SELECT COUNT(*)
            FROM vulnerabilities v
            JOIN components c
                ON v.component_id = c.component_id
            WHERE c.scan_id = ?
            """,
            (scan_id,),
        ).fetchone()[0]

        conn.execute(
            """
            UPDATE scans
            SET total_components = ?,
                total_vulns = ?
            WHERE scan_id = ?
            """,
            (comps, vulns, scan_id),
        )


def get_scan_findings(scan_id):
    """Return every vulnerability of a scan joined with its component."""

    with get_connection() as conn:

        rows = conn.execute(
            """
            SELECT
                c.package_name,
                c.version,
                c.ecosystem,
                c.is_direct,
                v.vuln_id,
                v.cve_id,
                v.osv_id,
                v.summary,
                v.cvss_score,
                v.epss_score,
                v.severity,
                v.fix_version,
                v.risk_score,
                v.vex_status
            FROM vulnerabilities v
            JOIN components c
                ON v.component_id = c.component_id
            WHERE c.scan_id = ?
            ORDER BY v.risk_score DESC
            """,
            (scan_id,),
        ).fetchall()

        return [dict(r) for r in rows]


def get_scan_components(scan_id):
    """Return all components belonging to a scan."""

    with get_connection() as conn:

        rows = conn.execute(
            """
            SELECT *
            FROM components
            WHERE scan_id = ?
            ORDER BY package_name
            """,
            (scan_id,),
        ).fetchall()

        return [dict(r) for r in rows]


def list_scans(project_name=None):
    """Return scan history, optionally filtered by project."""

    with get_connection() as conn:

        if project_name:

            rows = conn.execute(
                """
                SELECT *
                FROM scans
                WHERE project_name = ?
                ORDER BY scan_id DESC
                """,
                (project_name,),
            ).fetchall()

        else:

            rows = conn.execute(
                """
                SELECT *
                FROM scans
                ORDER BY scan_id DESC
                """
            ).fetchall()

        return [dict(r) for r in rows]