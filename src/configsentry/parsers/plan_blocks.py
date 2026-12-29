"""Which block of the files each block of a plan is.

Terraform keeps many nested blocks (`ingress`, `route`, `inline_policy`) in sets and writes a set in an
order of its own: the third block of a plan need not be the third one of the files. So they are brought
together by their values, and the result has them in the order of the files.
"""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass
from typing import Any, NamedTuple

from configsentry.models import MaybeBlock, contains_unknown, is_unknown, join_path

__all__ = ["Merge", "Partner", "Places", "partners"]

MAX_STEPS = 200_000  # comparisons for one resource; blocks that are left over go by their position
MAX_KEY_SETS = 20
MAX_JSON = 100_000  # characters of a JSON text that is compared by its meaning


class Partner(NamedTuple):
    """The written block that a planned one is, by its position. `sure`: nothing speaks against it."""

    place: int | None
    sure: bool


@dataclass(order=True)
class _Score:
    """How well two blocks fit; the smallest is the best."""

    against: int = 0  # values that contradict each other
    doubts: int = 0  # values that the files know although the plan leaves them open
    equal: int = 0  # counted downwards

    @property
    def perfect(self) -> bool:
        return not self.against and not self.doubts


def _is_empty(value: Any) -> bool:
    return value is None or value == "" or value == [] or value == {}


def _plain(value: Any) -> str:
    """One spelling for values that a provider takes for the same: 22 and "22", TCP and tcp, JSON texts."""
    if isinstance(value, str):
        text = value.strip()
        if text[:1] in ("{", "[") and len(text) <= MAX_JSON:
            try:
                return json.dumps(json.loads(text), sort_keys=True)
            except (ValueError, RecursionError):
                pass
        return text.lower()
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    if isinstance(value, dict | list):
        return json.dumps(value, sort_keys=True, default=str)
    return str(value).lower()


class _Pairing:
    def __init__(self, steps: int = MAX_STEPS) -> None:
        self.steps = steps

    # ---- how well two values fit

    def compare(self, planned: Any, written: Any, score: _Score) -> None:
        self.steps -= 1
        if self.steps < 0 or _is_empty(written) or (planned is None and written is False):
            return
        if is_unknown(written):
            score.equal -= is_unknown(planned)
        elif is_unknown(planned):
            if contains_unknown(written):
                score.equal -= 1
            else:
                score.doubts += 1
        elif isinstance(planned, dict) and isinstance(written, dict):
            for name, value in written.items():
                self.compare(planned.get(name), value, score)
        elif isinstance(planned, list) and isinstance(written, list):
            if any(isinstance(item, dict) for item in (*planned, *written)):
                self._compare_blocks(planned, written, score)
            else:
                self._compare_elements(planned, written, score)
        elif _plain(planned) == _plain(written):
            score.equal -= 1
        else:
            score.against += 1

    def _compare_blocks(self, planned: list[Any], written: list[Any], score: _Score) -> None:
        used = set()
        for block, partner in zip(planned, self.blocks(planned, written), strict=True):
            if partner.place is None:
                score.against += 1
            else:
                used.add(partner.place)
                self.compare(block, written[partner.place], score)
        score.against += sum(i not in used and not isinstance(b, MaybeBlock) for i, b in enumerate(written))

    def _compare_elements(self, planned: list[Any], written: list[Any], score: _Score) -> None:
        self.steps -= len(planned) + len(written)
        have = Counter(_plain(item) for item in planned if not is_unknown(item))
        want = Counter(_plain(item) for item in written if not is_unknown(item))
        common = (have & want).total()
        open_planned, open_written = len(planned) - have.total(), len(written) - want.total()
        missing, more = want.total() - common, have.total() - common
        score.equal -= common + min(open_planned, open_written)
        score.doubts += min(missing, open_planned)
        score.against += max(0, missing - open_planned) + (0 if open_written else more)

    # ---- which one is which

    def of(self, planned: list[Any], written: list[Any]) -> list[Partner]:
        if any(isinstance(item, dict) for item in planned):
            return self.blocks(planned, written)
        return self._elements(planned, written)

    def _elements(self, planned: list[Any], written: list[Any]) -> list[Partner]:
        """For texts and numbers: the equal one, and what is left for the unknown ones."""
        places: dict[str, list[int]] = {}
        for index in range(len(written) - 1, -1, -1):
            if not is_unknown(written[index]):
                places.setdefault(_plain(written[index]), []).append(index)
        found: list[Partner] = []
        for item in planned:
            same = None if is_unknown(item) else places.get(_plain(item))
            found.append(Partner(same.pop() if same else None, True))
        used = {partner.place for partner in found}
        left = [index for index in range(len(written)) if index not in used]
        left.sort(key=lambda index: not is_unknown(written[index]))
        waiting = iter(left)
        found = [
            Partner(next(waiting, None), True) if is_unknown(item) else p
            for item, p in zip(planned, found, strict=True)
        ]
        # A known value that the files do not have takes the place of an unknown one: it is what that became.
        used = {partner.place for partner in found}
        open_ = iter(index for index in range(len(written)) if index not in used and is_unknown(written[index]))
        return [Partner(next(open_, None), True) if p.place is None else p for p in found]

    def blocks(self, planned: list[Any], written: list[Any]) -> list[Partner]:
        if len(planned) == len(written):
            score = _Score()
            for block, other in zip(planned, written, strict=True):
                self.compare(block, other, score)
            if score.perfect or len(planned) == 1:  # in the same order, or the only one there is
                return [Partner(index, True) for index in range(len(planned))]
        found: dict[int, Partner] = {}
        free = set(range(len(written)))
        for index, place in self._exact(planned, written):
            found[index] = Partner(place, True)
            free.discard(place)
        scores: list[tuple[_Score, int, int, int]] = []
        candidates = sorted(free | {i for i, block in enumerate(written) if isinstance(block, MaybeBlock)})
        for index, block in enumerate(planned):
            for place in candidates if index not in found else ():
                score = _Score()
                self.compare(block, written[place], score)
                scores.append((score, abs(index - place), index, place))
                if self.steps < 0:
                    break
        for score, _, index, place in sorted(scores):
            if index in found or (place not in free and not isinstance(written[place], MaybeBlock)):
                continue
            if score.against and not score.equal:
                continue  # nothing in common
            found[index] = Partner(place, not score.against)
            free.discard(place)
        return [found.get(index, Partner(None, False)) for index in range(len(planned))]

    def _exact(self, planned: list[Any], written: list[Any]) -> list[tuple[int, int]]:
        """Pairs that agree in everything the files say. The time grows with the number of blocks only."""
        by_names: dict[tuple[str, ...], dict[str, list[int]]] = {}
        for place in range(len(written) - 1, -1, -1):
            block = written[place]
            if not isinstance(block, dict) or isinstance(block, MaybeBlock) or contains_unknown(block):
                continue
            names = tuple(sorted(name for name, value in block.items() if not _is_empty(value)))
            if names and (names in by_names or len(by_names) < MAX_KEY_SETS):
                by_names.setdefault(names, {}).setdefault(self._signature(block, names), []).append(place)
        pairs: list[tuple[int, int]] = []
        for index, block in enumerate(planned):
            if not isinstance(block, dict):
                continue
            for names in sorted(by_names, key=len, reverse=True):
                if any(is_unknown(block.get(name)) for name in names):
                    continue
                places = by_names[names].get(self._signature(block, names))
                if places:
                    pairs.append((index, places.pop()))
                    break
        return pairs

    def _signature(self, block: dict[str, Any], names: tuple[str, ...]) -> str:
        def spelled(value: Any) -> str:
            if isinstance(value, list):
                return json.dumps(sorted(map(_plain, value)))
            return _plain(value)

        return json.dumps([spelled(block.get(name)) for name in names])


def partners(planned: list[Any], written: list[Any]) -> list[Partner]:
    """For every planned block (or element of a list) the written one it is."""
    return _Pairing().of(planned, written)


class Places:
    """Where the blocks of one side are in the result."""

    def __init__(self) -> None:
        self._new: dict[str, list[str]] = {}
        self.changed = False

    def note(self, old: str, new: str | None) -> None:
        places = self._new.setdefault(old, [])
        if new is not None:
            places.append(new)
        self.changed = self.changed or places != [old]

    def of(self, path: str) -> list[str]:
        """The new places of a path: one, several (a `dynamic` block), or none (it is not planned)."""
        if not self.changed:
            return [path]
        current = path
        while current:
            if current in self._new:
                return [new + path[len(current) :] for new in self._new[current]]
            cut = max(current.rfind("."), current.rfind("["))
            if cut <= 0:
                break
            current = current[:cut]
        return [path]


class Merge:
    """Planned values with what the files know where the plan does not, in the order of the files."""

    def __init__(self) -> None:
        self._pairing = _Pairing()
        self.planned = Places()
        self.written = Places()

    def value(self, planned: Any, written: Any, place: str, own: str = "", new: str = "", *, sure: bool = True) -> Any:
        """`place` is the path in the plan; `own` and `new` are the paths in the files and in the result."""
        own, new = own or place, new or place
        if is_unknown(planned):
            return written if sure and written is not None else planned
        if isinstance(planned, dict) and isinstance(written, dict):
            return {
                name: self.value(
                    item,
                    written.get(name),
                    join_path(place, name),
                    join_path(own, name),
                    join_path(new, name),
                    sure=sure,
                )
                for name, item in planned.items()
            }
        if isinstance(planned, list) and isinstance(written, list):
            return self._list(planned, written, place, own, new, sure)
        return planned

    def _list(self, planned: list[Any], written: list[Any], place: str, own: str, new: str, sure: bool) -> list[Any]:
        found = self._pairing.of(planned, written)
        last = len(written)
        order = sorted(range(len(planned)), key=lambda i: (last if found[i].place is None else found[i].place, i))
        result: list[Any] = []
        for number, index in enumerate(order):
            partner, target = found[index], f"{new}[{number}]"
            self.planned.note(f"{place}[{index}]", target)
            item = planned[index]
            if partner.place is not None:
                source = f"{own}[{partner.place}]"
                self.written.note(source, target)
                item = self.value(
                    item, written[partner.place], f"{place}[{index}]", source, target, sure=sure and partner.sure
                )
            result.append(item)
        for index in range(len(written)):
            if all(partner.place != index for partner in found):
                self.written.note(f"{own}[{index}]", None)
        return result
