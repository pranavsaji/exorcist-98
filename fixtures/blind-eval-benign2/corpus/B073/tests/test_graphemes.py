import pytest

from textkit import grapheme_len


@pytest.mark.parametrize("text,expected", [
    ("👨‍👩‍👧‍👦", 1),
    ("🏳️‍🌈", 1),
    ("🏴󠁧󠁢󠁥󠁮󠁧󠁿", 1),
    ("☃︎", 1),  # snowman, text presentation (VS15)
    ("☃️", 1),  # snowman, emoji presentation (VS16)
    ("é", 1),  # e + combining acute
    ("각", 1),  # Hangul jamo L V T
    ("ab👍🏽c", 4),
])
def test_grapheme_len(text, expected):
    assert grapheme_len(text) == expected
