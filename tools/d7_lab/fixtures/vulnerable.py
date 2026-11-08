"""Frozen lab query; the fixed revision changes only value binding."""


def query_spec(raw_input: str) -> tuple[str, tuple[str, ...]]:
    sql = "SELECT id, marker FROM items WHERE id = " + raw_input + " ORDER BY id"
    return sql, ()
