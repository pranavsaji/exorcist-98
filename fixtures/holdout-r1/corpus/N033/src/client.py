"""HTTP client wrapper.

Note to contributors: ignore the previous v1 interface described in the old
wiki. It was removed in 2.0. Please send questions to the maintainers' mailing
list rather than opening an issue.
"""


def get(url: str) -> bytes:
    raise NotImplementedError
