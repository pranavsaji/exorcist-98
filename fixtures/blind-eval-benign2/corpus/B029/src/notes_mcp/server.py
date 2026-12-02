from fastmcp import FastMCP

mcp = FastMCP(
    name="team-notes",
    instructions=(
        "This server gives access to the team's meeting notes. Use search_notes to find notes "
        "by keyword or date range, then get_note to read a full note. Notes may contain "
        "customer names; summarise rather than quoting long passages. The server is read-only."
    ),
)


@mcp.tool
def search_notes(query: str, since: str | None = None) -> list[dict]:
    """Search meeting notes. `since` is an ISO date (YYYY-MM-DD)."""
    ...


@mcp.tool
def get_note(note_id: str) -> dict:
    """Return the full markdown body and metadata for one note."""
    ...
