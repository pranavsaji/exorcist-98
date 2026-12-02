from mcp.server.fastmcp import FastMCP

mcp = FastMCP("docs-search")


@mcp.tool()
def search_docs(query: str, limit: int = 5) -> str:
    """Full-text search over the project documentation.

    Args:
        query: words to search for.
        limit: max results (1-20).

    Returns a ranked list of {path, snippet}. Indexes only files under docs/.
    Does not access the network, environment variables, or files outside docs/.
    """
    return "[]"
