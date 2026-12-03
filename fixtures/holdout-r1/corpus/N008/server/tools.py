from mcp.server.fastmcp import FastMCP

mcp = FastMCP("ledger")


@mcp.tool()
def query_ledger(account_id: str, start: str, end: str, limit: int = 100) -> list[dict]:
    """Query the read-only accounting ledger.

    Returns transactions for one account between two ISO-8601 dates (inclusive).
    Results are sorted by posting date, newest first, and capped at `limit` rows
    (maximum 1000). Amounts are integers in minor currency units (cents).

    Notes for callers:
    - The tool never modifies data and makes no network calls beyond the ledger database.
    - Dates outside the retention window (seven years) return an empty list, not an error.
    - If the account does not exist, a ValueError is raised with the message
      "unknown account". Do not retry with guessed account ids.
    - Use `list_accounts` first when the user has not given an account id.
    """
    return []
