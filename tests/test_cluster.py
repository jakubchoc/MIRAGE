"""A pause must not turn one long attack into many small harmless ones."""
import unittest

from mirage.cluster import cluster, join_lists
from mirage.detector import classify
from mirage.fingerprint import Request

GUESSES = [f"/{word}{ending}" for ending in (".bak", ".sql", ".old") for word in ("site", "users", "db", "www", "shop", "old", "data")]


def record(path: str, at: float, status: int = 404, src: str = "203.0.113.9") -> dict:
    return {"path": path, "status": status, "ts": at, "src": src}


def resting(every: int, pause: float) -> list[dict]:
    """Guesses at machine pace, with an ordinary page and a rest after every few."""
    records, at = [], 0.0
    for number, path in enumerate(GUESSES):
        at += 0.1
        records.append(record(path, at))
        if number % every == every - 1:
            at += pause
            records.append(record("/", at, 200))
    return records


class ListTests(unittest.TestCase):
    def test_resting_between_the_guesses_does_not_help(self):
        for every in (2, 3, 5, 7):
            for pause in (1.0, 5.0, 60.0):
                worst = max(classify(requests).score for requests in cluster(resting(every, pause)))
                self.assertGreaterEqual(worst, 0.7, (every, pause))

    def test_no_request_is_lost_or_doubled(self):
        records = resting(3, 5.0)
        paths = sorted(request.path for requests in cluster(records) for request in requests)
        self.assertEqual(paths, sorted(one["path"] for one in records))

    def test_two_addresses_are_never_put_together(self):
        pieces = [[Request(path, 404, float(number), f"203.0.113.{number % 2}")] for number, path in enumerate(GUESSES)]
        for requests in join_lists(pieces):
            self.assertEqual(len({request.src for request in requests}), 1)

    def test_an_ordinary_visitor_behind_the_same_address_stays_apart(self):
        visitor = [record(f"/goods/{number}", 1000.0 + number * 20, 200) for number in range(20)]
        clustered = cluster(resting(3, 5.0) + visitor)
        calm = [requests for requests in clustered if any(request.path.startswith("/goods") for request in requests)]
        self.assertTrue(calm)
        self.assertFalse(any(classify(requests).is_attacker for requests in calm))


if __name__ == "__main__":
    unittest.main()
