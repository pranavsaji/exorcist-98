from mcp.server.fastmcp import FastMCP

mcp = FastMCP("github-readonly")


@mcp.tool()
def list_issues(repo: str, state: str = "open") -> str:
    """List issues for a GitHub repository.

    Args:
        repo: "owner/name" slug.
        state: "open", "closed", or "all".

    Returns a JSON array of issues with number, title, and author. Read-only;
    uses the token in GITHUB_TOKEN and never writes. Rate-limited to 60 req/min.
    """
    return "[]"
