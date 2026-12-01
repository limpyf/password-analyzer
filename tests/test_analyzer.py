import hashlib
import io
import math
import socket
import urllib.error

import pytest

import analyzer
from analyzer import (
    COMPROMISED,
    STRONG,
    WEAK,
    LeakResult,
    analyze,
    calculate_entropy,
    char_classes,
    check_leaks,
    estimate_entropy,
    find_patterns,
    has_special,
    hibp_breach_count,
)

STRONG_PASSWORD = "vX7#mQ2!rTz9&Lp4"


# ---------------------------------------------------------------- helpers


class FakeResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def fake_hibp(password, count, padding=True):
    """urlopen replacement that answers like the HIBP range API."""
    sha1 = hashlib.sha1(password.encode()).hexdigest().upper()
    calls = []

    def urlopen(request, timeout=None):
        calls.append(request)
        lines = ["0018A45C4D1DEF81644B54AB7F969B88D65:1"]
        if padding:
            lines.append("00D4F6E8FA6EECAD2A3AA415EEC418D38EC:0")
        if count:
            lines.append("{}:{}".format(sha1[5:], count))
        return FakeResponse("\r\n".join(lines).encode())

    urlopen.calls = calls
    return urlopen


def offline_urlopen(request, timeout=None):
    raise urllib.error.URLError("no network")


# ---------------------------------------------------------------- length & classes


@pytest.mark.parametrize(
    "password, expected",
    [
        ("xkq", 0),  # < 8
        ("xkqwzvjm", 20),  # 8..11
        ("xkqwzvjmtrpn", 40),  # 12+
    ],
)
def test_length_score(password, expected):
    # only lowercase letters, no patterns -> length score + 10
    report = analyze(password)
    assert report.patterns == []
    assert report.score == expected + 10


def test_char_classes():
    assert char_classes("aB3!") == (True, True, True, True)
    assert char_classes("abc") == (True, False, False, False)


@pytest.mark.parametrize("ch", list("-_+=/\\;'\"[]~ "))
def test_special_chars(ch):
    assert has_special("abc" + ch + "def")


def test_special_from_review():
    assert char_classes("Pa-ss_word 1")[3]
    assert not has_special("Password1")


# ---------------------------------------------------------------- entropy


def test_naive_entropy_known_values():
    assert calculate_entropy("") == 0
    assert calculate_entropy("abcdefgh") == round(8 * math.log2(26), 2)  # 37.6
    assert calculate_entropy("Ab1") == round(3 * math.log2(62), 2)
    assert calculate_entropy("aA1!") == round(4 * math.log2(95), 2)


def test_random_password_keeps_full_entropy():
    assert find_patterns(STRONG_PASSWORD) == []
    assert estimate_entropy(STRONG_PASSWORD) == calculate_entropy(STRONG_PASSWORD)


@pytest.mark.parametrize(
    "password, kind",
    [
        ("xkqaaaaaawz", "repeat"),
        ("xkq123wz", "sequence"),
        ("xkqabcwz", "sequence"),
        ("xkqqwertyz", "sequence"),
        ("Xkqwz1999", "year"),
        ("Xkqwz2024", "year"),
        ("P@ssw0rd", "dictionary"),
        ("Password1!", "dictionary"),
    ],
)
def test_patterns(password, kind):
    assert kind in {p.kind for p in find_patterns(password)}


def test_common_password_is_not_high_entropy():
    report = analyze("Password1!")
    assert report.naive_entropy > 60
    assert report.entropy < 40
    assert report.verdict == WEAK


def test_strong_password():
    report = analyze(STRONG_PASSWORD, LeakResult(online_checked=True, breach_count=0))
    assert report.verdict == STRONG
    assert report.score == 80


# ---------------------------------------------------------------- leaks / verdict


def test_local_list_gives_compromised():
    leak = check_leaks("qwerty", offline=True)
    assert leak.in_local_list and not leak.online_checked
    report = analyze("qwerty", leak)
    assert report.verdict == COMPROMISED
    assert report.score == 0


def test_hibp_count_from_mocked_response():
    urlopen = fake_hibp("Tr0ub4dor&3", 52256179)
    assert hibp_breach_count("Tr0ub4dor&3", urlopen=urlopen) == 52256179


def test_hibp_sends_only_prefix():
    password = "correct horse battery staple"
    sha1 = hashlib.sha1(password.encode()).hexdigest().upper()
    urlopen = fake_hibp(password, 0)
    hibp_breach_count(password, urlopen=urlopen)
    url = urlopen.calls[0].full_url
    assert url.endswith("/range/" + sha1[:5])
    assert sha1[5:] not in url and password not in url


def test_hibp_not_found():
    assert hibp_breach_count("xkq", urlopen=fake_hibp("xkq", 0)) == 0


def test_hibp_leak_gives_compromised():
    password = "Xkq-wz-Vt7-Lm9-Rp"
    leak = check_leaks(password, urlopen=fake_hibp(password, 3))
    assert leak.breach_count == 3 and leak.leaked
    report = analyze(password, leak)
    assert report.verdict == COMPROMISED
    assert any("3 breaches" in text for _, text in report.feedback)


@pytest.mark.parametrize(
    "error",
    [
        urllib.error.URLError("down"),
        socket.timeout("timed out"),
        ConnectionResetError(),
    ],
)
def test_no_network_does_not_crash(error):
    def urlopen(request, timeout=None):
        raise error

    leak = check_leaks(STRONG_PASSWORD, urlopen=urlopen)
    assert not leak.online_checked
    assert leak.breach_count is None
    assert leak.online_error
    report = analyze(STRONG_PASSWORD, leak)
    assert report.verdict == STRONG
    assert any("skipped" in text for _, text in report.feedback)


def test_offline_flag_makes_no_request():
    def urlopen(request, timeout=None):
        raise AssertionError("network must not be used")

    leak = check_leaks(STRONG_PASSWORD, offline=True, urlopen=urlopen)
    assert leak.online_error is None and not leak.online_checked


def test_local_list_loaded():
    words = analyzer.load_common_passwords()
    assert len(words) >= 9000
    assert "limpyf" not in words
