"""Neutralising untrusted text, and keeping third-party parsers off the terminal."""

from __future__ import annotations

import threading
import time
import warnings

from configsentry.sanitize import clean, clean_line, library_warnings_off


def test_clean_removes_control_bidi_and_invisible_characters() -> None:
    pieces = [
        "a",
        chr(0x1B) + "[31m",  # ANSI colour sequence: the escape goes, the visible rest stays
        "b",
        chr(0x202E),  # right-to-left override
        "c",
        chr(0x200B),  # zero-width space
        "d",
        chr(0xFFFE),  # noncharacter (not allowed in XML)
        chr(0xFFFF),
        "e",
        chr(0xE0041),  # invisible "tag" letter
        chr(0xE007F),
        "f",
        chr(0x7F),
        chr(0x9B),  # C1 control sequence introducer
        chr(0x00),
        "g",
    ]
    assert clean("".join(pieces)) == "a[31mbcdefg"


def test_clean_keeps_tabs_line_breaks_and_ordinary_unicode() -> None:
    text = "name:\tcaf" + chr(0xE9) + "\nsecond line " + chr(0x4E2D) + " " + chr(0x1F600)
    assert clean(text) == text


def test_clean_line_folds_whitespace_and_truncates() -> None:
    assert clean_line("  one\r\n\ttwo  ") == "one two"
    assert clean_line("x" * 50, 10) == "xxxxxxx..."
    assert clean_line("short", 10) == "short"


def test_warnings_are_off_inside_the_block_only_and_the_filters_come_back() -> None:
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        before = list(warnings.filters)
        with library_warnings_off():
            warnings.warn("from a library", UserWarning, stacklevel=1)
            with library_warnings_off():  # a parser that calls a parser does not block itself
                warnings.warn("from a library", UserWarning, stacklevel=1)
        assert warnings.filters == before
        warnings.warn("after the block", UserWarning, stacklevel=1)
    assert [str(warning.message) for warning in caught] == ["after the block"]


def test_two_threads_do_not_restore_each_others_warning_filters() -> None:
    """`warnings.catch_warnings` saves and restores the filters of the whole process.

    If a second thread goes in while a first is inside and comes out after it, the second puts
    back what the first had set, and "ignore everything" stays behind for the rest of the
    program. The lock lets one thread in at a time. Here the second thread tries exactly that.
    """
    first_inside, second_trying, first_out = threading.Event(), threading.Event(), threading.Event()

    def first() -> None:
        with library_warnings_off():
            first_inside.set()
            second_trying.wait(timeout=30)
            time.sleep(0.05)  # time for the second thread to get in, if nothing stops it
        first_out.set()

    def second() -> None:
        first_inside.wait(timeout=30)
        second_trying.set()
        with library_warnings_off():
            first_out.wait(timeout=30)

    with warnings.catch_warnings():
        warnings.simplefilter("always")
        before = list(warnings.filters)
        threads = [threading.Thread(target=first), threading.Thread(target=second)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=60)
        assert not any(thread.is_alive() for thread in threads)
        assert warnings.filters == before
