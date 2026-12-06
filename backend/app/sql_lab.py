import threading

from sqlalchemy import create_engine, text
from sqlalchemy.pool import StaticPool

engine = create_engine(
    "sqlite://",
    connect_args={"check_same_thread": False},
    poolclass=StaticPool,
)
_lock = threading.RLock()

with engine.begin() as connection:
    connection.exec_driver_sql(
        "CREATE TABLE sql_lab_records ("
        "id INTEGER PRIMARY KEY, "
        "name VARCHAR(120) NOT NULL UNIQUE, "
        "department VARCHAR(80) NOT NULL, "
        "note VARCHAR(200) NOT NULL)"
    )
    connection.execute(
        text("INSERT INTO sql_lab_records (name, department, note) VALUES (:name, :department, :note)"),
        [
            {"name": "Alex Example", "department": "Engineering", "note": "Synthetic training record A"},
            {"name": "Jordan Sample", "department": "Operations", "note": "Synthetic training record B"},
            {"name": "Riley Demo", "department": "Research", "note": "Synthetic training record C"},
        ],
    )


def search(name: str, *, vulnerable: bool) -> list[dict[str, object]]:
    if vulnerable:
        statement = text(
            f"SELECT id, name, department, note FROM sql_lab_records WHERE name = '{name}' ORDER BY id"
        )
        parameters = {}
    else:
        statement = text(
            "SELECT id, name, department, note FROM sql_lab_records WHERE name = :name ORDER BY id"
        )
        parameters = {"name": name}

    with _lock, engine.connect() as connection:
        return [dict(row) for row in connection.execute(statement, parameters).mappings().all()]
