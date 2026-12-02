import json
from pathlib import Path


def test_tools_list_parses():
    data = json.loads((Path(__file__).parent / "fixtures/tools_list_response.json").read_text())
    names = [t["name"] for t in data["result"]["tools"]]
    assert names == ["create_invoice"]
