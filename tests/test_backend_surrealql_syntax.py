import pytest
from sigma.collection import SigmaCollection
from sigma.backends.surrealql import SurrealQLBackend


@pytest.fixture
def surrealql_backend():
    return SurrealQLBackend()


def test_surrealql_not_single_expression(surrealql_backend: SurrealQLBackend):
    assert (
        surrealql_backend.convert(
            SigmaCollection.from_yaml(
                """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA: 1
                filter:
                    fieldB: 2
                condition: sel and not filter
        """
            )
        )
        == ["SELECT * FROM <TABLE_NAME> WHERE fieldA=1 AND (NOT (fieldB=2));"]
    )


def test_surrealql_not_group_expression(surrealql_backend: SurrealQLBackend):
    assert (
        surrealql_backend.convert(
            SigmaCollection.from_yaml(
                """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA: 1
                    fieldB: 2
                condition: not sel
        """
            )
        )
        == ["SELECT * FROM <TABLE_NAME> WHERE NOT (fieldA=1 AND fieldB=2);"]
    )


def test_surrealql_not_field_not_exists(surrealql_backend: SurrealQLBackend):
    assert (
        surrealql_backend.convert(
            SigmaCollection.from_yaml(
                """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA|exists: false
                condition: not sel
        """
            )
        )
        == ["SELECT * FROM <TABLE_NAME> WHERE NOT (fieldA IS NONE);"]
    )


@pytest.mark.parametrize(
    "regex,expected",
    [
        ("foo/bar", "foo\\/bar"),
        ("foo\\/bar", "foo\\/bar"),
        ("c:\\\\windows", "c:\\x5Cwindows"),
        ("c:\\\\/", "c:\\x5C\\/"),
        ("\\d+/[/]", "\\d+\\/[\\/]"),
    ],
)
def test_surrealql_regex_slash_escaping(surrealql_backend: SurrealQLBackend, regex, expected):
    assert surrealql_backend.convert(
        SigmaCollection.from_yaml(
            f"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA|re: '{regex}'
                condition: sel
        """
        )
    ) == [f"SELECT * FROM <TABLE_NAME> WHERE fieldA=/{expected}/;"]


def test_surrealql_regex_slash_escaping_with_flag(surrealql_backend: SurrealQLBackend):
    assert (
        surrealql_backend.convert(
            SigmaCollection.from_yaml(
                """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA|re|i: foo/bar
                condition: sel
        """
            )
        )
        == ["SELECT * FROM <TABLE_NAME> WHERE fieldA=/(?i)foo\\/bar/;"]
    )
