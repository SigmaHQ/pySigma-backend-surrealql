"""
Integration tests: run converted queries against a real SurrealDB instance.

The tests expect a SurrealDB server reachable at SURREALDB_URL (default: http://localhost:8000)
with root credentials SURREALDB_USER/SURREALDB_PASS (default: root/root), e.g. started with:

    docker run --rm -p 8000:8000 surrealdb/surrealdb:v2 start --user root --pass root memory

If no server is reachable, the tests are skipped, unless SURREALDB_REQUIRED is set to a non-empty
value (as in CI), in which case they fail.
"""

import base64
import json
import os
import urllib.error
import urllib.request

import pytest
from sigma.backends.surrealql import SurrealQLBackend
from sigma.collection import SigmaCollection

SURREALDB_URL = os.environ.get("SURREALDB_URL", "http://localhost:8000").rstrip("/")
SURREALDB_USER = os.environ.get("SURREALDB_USER", "root")
SURREALDB_PASS = os.environ.get("SURREALDB_PASS", "root")
SURREALDB_NAMESPACE = "sigma"
SURREALDB_DATABASE = "test"
TABLE = "event"

TEST_DATA = f"""
REMOVE TABLE IF EXISTS {TABLE};
CREATE {TABLE}:1 CONTENT {{
    fieldA: "valueA",
    fieldB: "valueB",
    num: 10,
    flag: true,
    ip: "10.1.2.3",
    image: "C:\\\\Windows\\\\System32\\\\cmd.exe",
    commandline: "cmd.exe /c whoami && hostname",
    quote: "it's",
    field_with_space: "spaced",
    nullfield: NULL,
}};
CREATE {TABLE}:2 CONTENT {{
    fieldA: "valueA",
    fieldB: "other",
    num: 3,
    flag: false,
    ip: "192.168.1.1",
    image: "C:\\\\Program Files\\\\App\\\\app.exe",
    commandline: "app.exe whoami",
    quote: "its",
}};
CREATE {TABLE}:3 CONTENT {{
    fieldA: "valueC",
    fieldB: "valueB",
    casefield: "MixedCase",
}};
"""


def surrealdb_query(query: str) -> list:
    """Run SurrealQL statements via the HTTP API and return the per-statement results."""
    request = urllib.request.Request(
        f"{SURREALDB_URL}/sql",
        data=query.encode("utf-8"),
        method="POST",
        headers={
            "Accept": "application/json",
            "Authorization": "Basic "
            + base64.b64encode(f"{SURREALDB_USER}:{SURREALDB_PASS}".encode()).decode(),
            "surreal-ns": SURREALDB_NAMESPACE,
            "surreal-db": SURREALDB_DATABASE,
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            results = json.load(response)
    except urllib.error.HTTPError as error:
        pytest.fail(f"Query rejected by SurrealDB: {query}\n{error.read().decode()}")
    for result in results:
        assert result["status"] == "OK", f"Query failed: {query}\n{result}"
    return [result["result"] for result in results]


def surrealdb_available() -> bool:
    try:
        with urllib.request.urlopen(f"{SURREALDB_URL}/health", timeout=10) as response:
            return response.status == 200
    except (urllib.error.URLError, OSError):
        return False


@pytest.fixture(scope="module")
def surrealdb():
    if not surrealdb_available():
        message = f"SurrealDB not reachable at {SURREALDB_URL}"
        if os.environ.get("SURREALDB_REQUIRED"):
            pytest.fail(message)
        pytest.skip(message)
    surrealdb_query(TEST_DATA)


@pytest.fixture
def surrealql_backend():
    backend = SurrealQLBackend()
    backend.table = TABLE
    return backend


def matching_ids(backend: SurrealQLBackend, detection: str) -> set:
    """Convert a Sigma detection, run the query in SurrealDB and return the ids of matched records."""
    rule = f"""
title: Test
status: test
logsource:
    category: test_category
    product: test_product
detection:
{detection}
"""
    queries = backend.convert(SigmaCollection.from_yaml(rule))
    assert len(queries) == 1
    result = surrealdb_query(queries[0])[-1]
    return {record["id"].split(":", 1)[1] for record in result}


@pytest.mark.parametrize(
    "detection,expected",
    [
        pytest.param(
            """
    sel:
        fieldA: valueA
        fieldB: valueB
    condition: sel
""",
            {"1"},
            id="and",
        ),
        pytest.param(
            """
    sel1:
        fieldA: valueC
    sel2:
        fieldB: other
    condition: 1 of sel*
""",
            {"2", "3"},
            id="or",
        ),
        pytest.param(
            """
    sel:
        fieldA:
            - valueA
            - valueC
    condition: sel
""",
            {"1", "2", "3"},
            id="value-list",
        ),
        pytest.param(
            """
    sel:
        fieldA: valueA
    filter:
        fieldB: valueB
    condition: sel and not filter
""",
            {"2"},
            id="not",
        ),
        pytest.param(
            """
    sel:
        image: 'C:\\Windows\\System32\\cmd.exe'
    condition: sel
""",
            {"1"},
            id="backslash-equals",
        ),
        pytest.param(
            """
    sel:
        image|contains: System32
    condition: sel
""",
            {"1"},
            id="contains",
        ),
        pytest.param(
            """
    sel:
        commandline|contains|all:
            - whoami
            - hostname
    condition: sel
""",
            {"1"},
            id="contains-all",
        ),
        pytest.param(
            """
    sel:
        image|startswith: 'C:\\Program Files\\'
    condition: sel
""",
            {"2"},
            id="startswith",
        ),
        pytest.param(
            """
    sel:
        image|endswith: '\\cmd.exe'
    condition: sel
""",
            {"1"},
            id="endswith",
        ),
        pytest.param(
            """
    sel:
        fieldB|re: '^val.*B$'
    condition: sel
""",
            {"1", "3"},
            id="regex",
        ),
        pytest.param(
            """
    sel:
        fieldB|re|i: '^VALUEB$'
    condition: sel
""",
            {"1", "3"},
            id="regex-case-insensitive",
        ),
        pytest.param(
            """
    sel:
        ip|cidr: 10.0.0.0/8
    condition: sel
""",
            {"1"},
            id="cidr",
        ),
        pytest.param(
            """
    sel:
        num: 10
    condition: sel
""",
            {"1"},
            id="number",
        ),
        pytest.param(
            """
    sel:
        num|gt: 5
    condition: sel
""",
            {"1"},
            id="compare-gt",
        ),
        pytest.param(
            """
    sel:
        num|lte: 3
    condition: sel
""",
            {"2"},
            id="compare-lte",
        ),
        pytest.param(
            """
    sel:
        flag: true
    condition: sel
""",
            {"1"},
            id="boolean",
        ),
        pytest.param(
            """
    sel:
        nullfield: null
    condition: sel
""",
            {"1"},
            id="null",
        ),
        pytest.param(
            """
    sel:
        ip|exists: true
    condition: sel
""",
            {"1", "2"},
            id="exists",
        ),
        pytest.param(
            """
    sel:
        ip|exists: false
    condition: sel
""",
            {"3"},
            id="not-exists",
        ),
        pytest.param(
            """
    sel:
        field with space: spaced
    condition: sel
""",
            {"1"},
            id="field-with-space",
        ),
        pytest.param(
            """
    sel:
        quote: "it's"
    condition: sel
""",
            {"1"},
            id="quote-in-value",
        ),
        pytest.param(
            """
    sel:
        casefield: mixedcase
    condition: sel
""",
            {"3"},
            id="case-insensitive-equals",
        ),
        pytest.param(
            """
    sel:
        casefield|contains: mixed
    condition: sel
""",
            {"3"},
            id="case-insensitive-contains",
        ),
        pytest.param(
            """
    sel:
        casefield|cased: MixedCase
    condition: sel
""",
            {"3"},
            id="cased-equals",
        ),
        pytest.param(
            """
    sel:
        casefield|cased: mixedcase
    condition: sel
""",
            set(),
            id="cased-equals-no-match",
        ),
        pytest.param(
            """
    sel:
        casefield|cased|contains: dCa
    condition: sel
""",
            {"3"},
            id="cased-contains",
        ),
        pytest.param(
            """
    sel:
        fieldA: valueA
        fieldB: valueB
    condition: not sel
""",
            {"2", "3"},
            id="not-and",
        ),
        pytest.param(
            """
    sel:
        image|endswith: '.exe'
    condition: not sel
""",
            {"3"},
            id="not-missing-field",
        ),
        pytest.param(
            """
    sel:
        fieldA|lt: 5
    condition: sel
""",
            set(),
            id="compare-string-field",
        ),
    ],
)
def test_surrealql_query_against_surrealdb(
    surrealdb, surrealql_backend: SurrealQLBackend, detection: str, expected: set
):
    assert matching_ids(surrealql_backend, detection) == expected
