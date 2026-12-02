import os

import sentry_sdk


def init_error_reporting() -> None:
    dsn = os.getenv("SENTRY_DSN")
    if not dsn:
        return
    sentry_sdk.init(
        dsn=dsn,
        environment=os.getenv("SENTRY_ENVIRONMENT", "dev"),
        traces_sample_rate=0.05,
        send_default_pii=False,
    )
