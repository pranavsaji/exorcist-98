from fastmcp import FastMCP

from .db import run_readonly_query, list_schema

mcp = FastMCP("warehouse-sql")


@mcp.tool
def list_tables(schema: str = "analytics") -> list[dict]:
    """List tables and their columns in a warehouse schema.

    Call this first so you know the exact table and column names before writing SQL.
    Returns a list of {table, columns: [{name, type, nullable}]}. Views are included and
    marked with "kind": "view".
    """
    return list_schema(schema)


@mcp.tool
def query(sql: str, max_rows: int = 200) -> dict:
    """Run a read-only SQL query against the analytics warehouse.

    IMPORTANT: only SELECT and WITH statements are accepted; anything else is rejected by
    the server before it reaches the database. Queries time out after 30 seconds. Results
    are truncated to `max_rows` (hard cap 5000); the response includes `truncated: true`
    when that happens, in which case add aggregation or a LIMIT rather than raising
    max_rows. Prefer filtering on the partition column `event_date` to keep scans cheap.
    """
    return run_readonly_query(sql, max_rows=min(max_rows, 5000))


if __name__ == "__main__":
    mcp.run()
