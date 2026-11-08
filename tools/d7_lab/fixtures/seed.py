"""Create a new D7 synthetic SQLite seed; never modify an existing database."""

import argparse
from pathlib import Path
import sqlite3

SEED_ROWS = ((7, "synthetic-seven"), (8, "synthetic-eight"))


def create_seed(path: Path) -> None:
    with path.open("xb"):
        pass
    connection = sqlite3.connect(path)
    try:
        connection.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, marker TEXT NOT NULL)")
        connection.executemany("INSERT INTO items (id, marker) VALUES (?, ?)", SEED_ROWS)
        connection.commit()
    finally:
        connection.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("path", type=Path)
    create_seed(parser.parse_args().path)
