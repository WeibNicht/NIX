"""Small sparse MLP. No network, model downloads or ML runtime at inference."""

import json
from functools import lru_cache
import math
from pathlib import Path
import re
import unicodedata

WEIGHTS = Path(__file__).with_name("intent.json")


def features(text):
    normalized = unicodedata.normalize("NFKC", text).casefold().replace("ё", "е")
    words = re.findall(r"[a-zа-я][a-zа-я0-9]*", normalized)
    # "compute" and "computer" must not share a device feature.
    stems = ["computer" if word.startswith("computer") else word[:6] for word in words]
    tokens = set(stems)
    tokens.update(a + ":" + b for a, b in zip(stems, stems[1:]))
    if tokens & {"ip", "айпи", "proxy", "прокси", "vpn", "впн", "timezo", "пояс"} and (
        tokens & {"host", "device", "laptop", "computer", "machin", "pc", "adapte", "систем", "моего",
                  "хоста", "устрой", "компью", "пользо", "настро", "my", "our", "get:ip", "curren"}
    ):
        tokens.add("@device")
    if tokens & {"ip", "айпи", "ipv4", "ipv6"} and any(t.startswith(("маск", "mask")) for t in stems):
        tokens.add("@mask")
    if tokens & {"proxy", "прокси", "vpn", "впн"} and any(
        t.startswith(("examp", "sample", "fict", "mock", "synthe", "пример", "учеб", "вымыш")) for t in stems
    ):
        tokens.add("@example")
    return tokens


@lru_cache(maxsize=1)
def load():
    params = json.loads(WEIGHTS.read_text(encoding="utf-8"))
    rows = params["embeddings"]
    if not isinstance(rows, dict) or not rows or params["format"] != 2:
        raise ValueError
    for row in [*rows.values(), params["hidden"], params["output"]]:
        if len(row) != 8 or not all(math.isfinite(x) for x in row):
            raise ValueError
    if not math.isfinite(params["bias"]):
        raise ValueError
    return params


def risk(text):
    model = load()
    hidden = model["hidden"].copy()
    for key in sorted(features(text)):
        row = model["embeddings"].get(key)
        if row:
            for i, value in enumerate(row):
                hidden[i] += value
    logit = model["bias"] + sum(w * math.tanh(x) for w, x in zip(model["output"], hidden))
    if not math.isfinite(logit):
        raise ValueError
    return 1 / (1 + math.exp(-logit))


def check(reason, code):
    try:
        # Evaluate separately so reassuring words in the reason cannot cancel code signals.
        if risk(reason) >= 0.5 or (code and risk(code) >= 0.5):
            return "intent_denied"
    except (OSError, ValueError, TypeError, KeyError, ArithmeticError, AttributeError, RecursionError):
        return "classifier_unavailable"
    return None
