"""Reproduce the three source scores from the Cowrie lab snapshot."""

WEIGHTS = {"download": 12, "reconnaissance": 4}

# Only categories observed in this snapshot are included.
# Source, rows, failures, successes, download events, categories, expected score
SAMPLES = [
    ("198.51.100.23", 5, 1, 1, 1, ["download"], 34),
    ("127.0.0.1", 83, 0, 5, 0, ["download", "reconnaissance"], 32),
    ("192.0.2.10", 5, 2, 0, 0, ["download", "reconnaissance"], 20),
]


def score(failures, successes, downloads, categories):
    """Apply event caps and count each behaviour category once."""
    points = (
        min(2 * failures, 20)
        + min(8 * successes, 16)
        + min(12 * downloads, 24)
        + sum(WEIGHTS[key] for key in set(categories))
    )
    return min(points, 100)


if __name__ == "__main__":
    print("Source           Rows  Score")
    for ip, rows, failed, successful, transfers, labels, expected in SAMPLES:
        actual = score(failed, successful, transfers, labels)
        if actual != expected:
            raise ValueError(f"{ip}: expected {expected}, got {actual}")
        print(f"{ip:<16} {rows:>4}  {actual:>5}")
