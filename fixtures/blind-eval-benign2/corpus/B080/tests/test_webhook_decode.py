import base64
import gzip
import json

from tests.fixtures.webhook_payloads import ORDER_CREATED_GZ_B64


def test_decode_order_created():
    payload = json.loads(gzip.decompress(base64.b64decode(ORDER_CREATED_GZ_B64)))
    assert payload["event"] == "order.created"
    assert payload["total"] == 3998
