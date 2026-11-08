"""Safe reference: the input is one bound value, not SQL syntax."""


def query_spec(raw_input: str) -> tuple[str, tuple[str, ...]]:
    sql = "SELECT id, marker FROM items WHERE id = ? ORDER BY id"
    return sql, (raw_input,)
