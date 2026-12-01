"""Password analysis logic.

Everything here returns plain data (no console output, no rich markup),
so it can be tested without a terminal.
"""

import hashlib
import http.client
import math
import re
import urllib.request
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Callable, FrozenSet, List, Optional, Set, Tuple

# Any character that is not a letter or a digit counts as "special":
# punctuation, - _ + = / \ ; ' " [ ] ~, spaces, emoji, etc.
SPECIAL_CHAR_RE = re.compile(r"[\W_]")

COMMON_PASSWORDS_FILE = (
    Path(__file__).resolve().parent / "data" / "common-passwords.txt"
)

HIBP_RANGE_URL = "https://api.pwnedpasswords.com/range/{prefix}"
HIBP_TIMEOUT = 5.0
USER_AGENT = "password-analyzer-cli"

KEYBOARD_ROWS = ("1234567890", "qwertyuiop", "asdfghjkl", "zxcvbnm")
LEET_MAP = str.maketrans(
    {
        "@": "a",
        "4": "a",
        "8": "b",
        "3": "e",
        "1": "i",
        "!": "i",
        "0": "o",
        "$": "s",
        "5": "s",
        "7": "t",
        "+": "t",
        "2": "z",
    }
)
YEAR_AT_END_RE = re.compile(r"(?:19|20)\d{2}$")

# Verdicts
COMPROMISED = "COMPROMISED"
WEAK = "WEAK"
MODERATE = "MODERATE"
STRONG = "STRONG"

# Feedback levels
BAD, WARN, GOOD, INFO = "bad", "warn", "good", "info"


# --------------------------------------------------------------------------
# Data classes
# --------------------------------------------------------------------------


@dataclass
class Pattern:
    """A predictable part of the password."""

    kind: str  # "dictionary", "repeat", "sequence", "year"
    start: int
    end: int  # exclusive
    bits: float  # estimated entropy of this part
    leet: bool = False


@dataclass
class LeakResult:
    in_local_list: bool = False
    online_checked: bool = False
    breach_count: Optional[int] = None  # None = online check not performed
    online_error: Optional[str] = None

    @property
    def leaked(self) -> bool:
        return self.in_local_list or bool(self.breach_count)


@dataclass
class Report:
    length: int
    has_lower: bool
    has_upper: bool
    has_digit: bool
    has_special: bool
    naive_entropy: float
    entropy: float
    patterns: List[Pattern]
    leak: Optional[LeakResult]
    score: int
    verdict: str
    feedback: List[Tuple[str, str]] = field(default_factory=list)


# --------------------------------------------------------------------------
# Character classes and entropy
# --------------------------------------------------------------------------


def has_special(password: str) -> bool:
    return SPECIAL_CHAR_RE.search(password) is not None


def char_classes(password: str) -> Tuple[bool, bool, bool, bool]:
    """Return (has_lower, has_upper, has_digit, has_special)."""
    return (
        any(c.islower() for c in password),
        any(c.isupper() for c in password),
        any(c.isdigit() for c in password),
        has_special(password),
    )


def pool_size(password: str) -> int:
    lower, upper, digit, special = char_classes(password)
    return 26 * lower + 26 * upper + 10 * digit + 33 * special


def calculate_entropy(password: str) -> float:
    """Naive entropy: length * log2(alphabet size).

    Assumes every character is chosen at random, so it overestimates
    passwords built from words and patterns. See estimate_entropy().
    """
    size = pool_size(password)
    if size == 0:
        return 0.0
    return round(len(password) * math.log2(size), 2)


# --------------------------------------------------------------------------
# Pattern detection
# --------------------------------------------------------------------------


@lru_cache(maxsize=None)
def load_common_passwords(path: Path = COMMON_PASSWORDS_FILE) -> FrozenSet[str]:
    try:
        with open(path, encoding="utf-8") as f:
            return frozenset(line.strip() for line in f if line.strip())
    except OSError:
        return frozenset()


def _find_dictionary(password: str, words: FrozenSet[str]) -> List[Pattern]:
    """Find common passwords/words (4+ letters), also with leetspeak (P@ssw0rd)."""
    lowered = password.lower()
    normalized = lowered.translate(LEET_MAP)
    word_bits = math.log2(max(len(words), 2))
    found = []
    i, n = 0, len(password)
    while i < n:
        match = None
        for j in range(n, i + 3, -1):  # longest match first, min length 4
            candidate = normalized[i:j]
            if candidate.isalpha() and candidate in words:
                match = j
                break
        if match is None:
            i += 1
            continue
        original = password[i:match]
        leet = lowered[i:match] != normalized[i:match]
        bits = word_bits
        if original != original.lower():
            bits += 1  # capitalization
        if leet:
            bits += 1  # substitutions
        found.append(Pattern("dictionary", i, match, bits, leet))
        i = match
    return found


def _find_repeats(password: str, per_char: float) -> List[Pattern]:
    """Same character 3+ times in a row: aaa, 1111."""
    return [
        Pattern("repeat", m.start(), m.end(), per_char + math.log2(len(m.group())))
        for m in re.finditer(r"(.)\1{2,}", password)
    ]


def _find_sequences(password: str, per_char: float) -> List[Pattern]:
    """Alphabet/digit runs (abc, 321) and keyboard runs (qwerty, asdf)."""
    lowered = password.lower()
    n = len(lowered)
    found = []

    # abc / cba / 123 / 987
    i = 0
    while i < n - 2:
        step = ord(lowered[i + 1]) - ord(lowered[i])
        same_kind = (
            lowered[i].isalnum() and lowered[i].isalpha() == lowered[i + 1].isalpha()
        )
        if step in (1, -1) and same_kind:
            j = i + 1
            while (
                j < n
                and ord(lowered[j]) - ord(lowered[j - 1]) == step
                and lowered[j].isalpha() == lowered[i].isalpha()
                and lowered[j].isalnum()
            ):
                j += 1
            if j - i >= 3:
                found.append(Pattern("sequence", i, j, per_char + math.log2(j - i) + 1))
                i = j
                continue
        i += 1

    # qwerty / asdf / zxcv and reversed (4+ chars)
    rows = KEYBOARD_ROWS + tuple(r[::-1] for r in KEYBOARD_ROWS)
    i = 0
    while i < n - 3:
        best = 0
        for row in rows:
            j = i + 4
            while j <= n and lowered[i:j] in row:
                best = max(best, j)
                j += 1
        if best:
            found.append(
                Pattern("sequence", i, best, per_char + math.log2(best - i) + 1)
            )
            i = best
        else:
            i += 1
    return found


def _find_year(password: str) -> List[Pattern]:
    m = YEAR_AT_END_RE.search(password)
    if not m:
        return []
    return [Pattern("year", m.start(), m.end(), math.log2(200))]  # ~1900-2099


def find_patterns(
    password: str, words: Optional[FrozenSet[str]] = None
) -> List[Pattern]:
    """Return non-overlapping predictable parts of the password."""
    if words is None:
        words = load_common_passwords()
    size = pool_size(password)
    per_char = math.log2(size) if size else 0.0

    # On equal length, the more specific pattern wins (sort is stable)
    candidates = (
        _find_repeats(password, per_char)
        + _find_sequences(password, per_char)
        + _find_year(password)
        + _find_dictionary(password, words)
    )
    candidates.sort(key=lambda p: p.end - p.start, reverse=True)
    covered: Set[int] = set()
    result = []
    for p in candidates:
        span = set(range(p.start, p.end))
        if span & covered:
            continue
        covered |= span
        result.append(p)
    result.sort(key=lambda p: p.start)
    return result


def estimate_entropy(password: str, patterns: Optional[List[Pattern]] = None) -> float:
    """Entropy that accounts for words and patterns.

    Characters inside a detected pattern are replaced by the pattern's
    own (much smaller) entropy; all other characters count as random.
    """
    if patterns is None:
        patterns = find_patterns(password)
    size = pool_size(password)
    if size == 0:
        return 0.0
    covered = sum(p.end - p.start for p in patterns)
    random_chars = len(password) - covered
    bits = random_chars * math.log2(size) + sum(p.bits for p in patterns)
    return round(min(bits, calculate_entropy(password)), 2)


# --------------------------------------------------------------------------
# Leak checks
# --------------------------------------------------------------------------


def check_local_list(password: str, words: Optional[FrozenSet[str]] = None) -> bool:
    if words is None:
        words = load_common_passwords()
    return password in words


def hibp_breach_count(
    password: str,
    urlopen: Callable = urllib.request.urlopen,
    timeout: float = HIBP_TIMEOUT,
) -> int:
    """Return how many times the password appears in HIBP Pwned Passwords.

    k-anonymity: only the first 5 hex chars of the SHA-1 hash are sent.
    The server answers with every hash suffix that shares this prefix,
    and the match is done locally.
    """
    sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]
    request = urllib.request.Request(
        HIBP_RANGE_URL.format(prefix=prefix),
        # Add-Padding hides the real size of the response
        headers={"User-Agent": USER_AGENT, "Add-Padding": "true"},
    )
    with urlopen(request, timeout=timeout) as response:
        body = response.read().decode("utf-8")
    for line in body.splitlines():
        hash_suffix, _, count = line.strip().partition(":")
        if hash_suffix.upper() == suffix:
            return int(count)  # padding entries have count 0
    return 0


def check_leaks(
    password: str,
    offline: bool = False,
    urlopen: Callable = urllib.request.urlopen,
) -> LeakResult:
    result = LeakResult(in_local_list=check_local_list(password))
    if offline:
        return result
    try:
        result.breach_count = hibp_breach_count(password, urlopen=urlopen)
        result.online_checked = True
    except (OSError, ValueError, http.client.HTTPException) as exc:
        # No network, timeout, HTTP error, broken response: never crash
        result.online_error = type(exc).__name__
    return result


# --------------------------------------------------------------------------
# Scoring
# --------------------------------------------------------------------------

PATTERN_PENALTY = {"dictionary": 30, "repeat": 10, "sequence": 10, "year": 10}
PATTERN_MESSAGE = {
    "dictionary": "Based on a common password or word",
    "repeat": "Repeated characters (e.g. aaa, 111)",
    "sequence": "Contains a sequence (e.g. abc, 123, qwerty)",
    "year": "Ends with a year (e.g. 1999, 2024)",
}


def verdict_for(score: int, leaked: bool) -> str:
    if leaked:
        return COMPROMISED
    if score < 40:
        return WEAK
    if score < 80:
        return MODERATE
    return STRONG


def analyze(password: str, leak: Optional[LeakResult] = None) -> Report:
    """Score the password. `leak` is the result of check_leaks() (optional)."""
    score = 0
    feedback: List[Tuple[str, str]] = []

    length = len(password)
    if length < 8:
        feedback.append((BAD, "Password too short"))
    elif length < 12:
        score += 20
        feedback.append((WARN, "Length is acceptable, but 12+ characters are better"))
    else:
        score += 40
        feedback.append((GOOD, "Great length"))

    lower, upper, digit, special = char_classes(password)
    for present, name in (
        (lower, "lowercase letters"),
        (upper, "uppercase letters"),
        (digit, "digits"),
        (special, "special characters"),
    ):
        if present:
            score += 10
        else:
            feedback.append((BAD, "No " + name))

    patterns = find_patterns(password)
    for kind in sorted({p.kind for p in patterns}, key=list(PATTERN_PENALTY).index):
        score -= PATTERN_PENALTY[kind]
        message = PATTERN_MESSAGE[kind]
        if kind == "dictionary" and any(p.leet for p in patterns):
            message += " with letter substitutions (e.g. P@ssw0rd)"
        feedback.append((BAD, message))
    score = max(score, 0)

    leaked = False
    if leak is not None:
        leaked = leak.leaked
        if leak.breach_count:
            feedback.insert(
                0,
                (
                    BAD,
                    "CRITICAL: found in {:,} breaches (Have I Been Pwned)".format(
                        leak.breach_count
                    ),
                ),
            )
        elif leak.in_local_list:
            feedback.insert(0, (BAD, "CRITICAL: in the list of most common passwords"))
        elif leak.online_checked:
            feedback.append((GOOD, "Not found in Have I Been Pwned"))
        if leak.online_error:
            feedback.append((WARN, "Online leak check skipped (network unavailable)"))
        elif not leak.online_checked:
            feedback.append((INFO, "Online leak check skipped (--offline)"))
        if not leak.in_local_list and not leak.breach_count:
            feedback.append((GOOD, "Not in the list of most common passwords"))

    naive = calculate_entropy(password)
    entropy = estimate_entropy(password, patterns)
    if entropy < 40:
        feedback.append((BAD, "Low entropy: {} bits".format(entropy)))
    elif entropy < 60:
        feedback.append((WARN, "Medium entropy: {} bits".format(entropy)))
    else:
        feedback.append((GOOD, "High entropy: {} bits".format(entropy)))

    if leaked:
        score = 0

    return Report(
        length=length,
        has_lower=lower,
        has_upper=upper,
        has_digit=digit,
        has_special=special,
        naive_entropy=naive,
        entropy=entropy,
        patterns=patterns,
        leak=leak,
        score=score,
        verdict=verdict_for(score, leaked),
        feedback=feedback,
    )
