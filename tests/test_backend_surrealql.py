import pytest
from sigma.collection import SigmaCollection
from sigma.backends.surrealql import SurrealQLBackend


@pytest.fixture
def surrealql_backend():
    return SurrealQLBackend()


def test_surrealql_and_expression(surrealql_backend: SurrealQLBackend):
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
                    fieldA: valueA
                    fieldB: valueB
                condition: sel
        """
            )
        )
        == ["SELECT * FROM <TABLE_NAME> WHERE (type::is::string(fieldA) AND string::lowercase(fieldA) = 'valuea') AND (type::is::string(fieldB) AND string::lowercase(fieldB) = 'valueb');"]
    )


def test_surrealql_or_expression(surrealql_backend: SurrealQLBackend):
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
                sel1:
                    fieldA: valueA
                sel2:
                    fieldB: valueB
                condition: 1 of sel*
        """
            )
        )
        == ["SELECT * FROM <TABLE_NAME> WHERE (type::is::string(fieldA) AND string::lowercase(fieldA) = 'valuea') OR (type::is::string(fieldB) AND string::lowercase(fieldB) = 'valueb');"]
    )


def test_surrealql_and_or_expression(surrealql_backend: SurrealQLBackend):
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
                    fieldA:
                        - valueA1
                        - valueA2
                    fieldB:
                        - valueB1
                        - valueB2
                condition: sel
        """
            )
        )
        == [
            "SELECT * FROM <TABLE_NAME> WHERE ((type::is::string(fieldA) AND string::lowercase(fieldA) = 'valuea1') OR (type::is::string(fieldA) AND string::lowercase(fieldA) = 'valuea2')) AND ((type::is::string(fieldB) AND string::lowercase(fieldB) = 'valueb1') OR (type::is::string(fieldB) AND string::lowercase(fieldB) = 'valueb2'));"
        ]
    )


def test_surrealql_or_and_expression(surrealql_backend: SurrealQLBackend):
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
                sel1:
                    fieldA: valueA1
                    fieldB: valueB1
                sel2:
                    fieldA: valueA2
                    fieldB: valueB2
                condition: 1 of sel*
        """
            )
        )
        == [
            "SELECT * FROM <TABLE_NAME> WHERE ((type::is::string(fieldA) AND string::lowercase(fieldA) = 'valuea1') AND (type::is::string(fieldB) AND string::lowercase(fieldB) = 'valueb1')) OR ((type::is::string(fieldA) AND string::lowercase(fieldA) = 'valuea2') AND (type::is::string(fieldB) AND string::lowercase(fieldB) = 'valueb2'));"
        ]
    )


def test_surrealql_in_expression(surrealql_backend: SurrealQLBackend):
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
                    fieldA:
                        - valueA
                        - valueB
                        - valueC*
                condition: sel
        """
            )
        )
        == [
            "SELECT * FROM <TABLE_NAME> WHERE (type::is::string(fieldA) AND string::lowercase(fieldA) = 'valuea') OR (type::is::string(fieldA) AND string::lowercase(fieldA) = 'valueb') OR (type::is::string(fieldA) AND string::starts_with(string::lowercase(fieldA),'valuec'));"
        ]
    )


def test_surrealql_regex_query(surrealql_backend: SurrealQLBackend):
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
                    fieldA|re: foo.*bar
                    fieldB: foo
                condition: sel
        """
            )
        )
        == ["SELECT * FROM <TABLE_NAME> WHERE fieldA=/foo.*bar/ AND (type::is::string(fieldB) AND string::lowercase(fieldB) = 'foo');"]
    )


def test_surrealql_cidr_query(surrealql_backend: SurrealQLBackend):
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
                    field|cidr: 192.168.0.0/16
                condition: sel
        """
            )
        )
        == ["SELECT * FROM <TABLE_NAME> WHERE (type::is::string(field) AND string::starts_with(string::lowercase(field),'192.168.'));"]
    )


def test_surrealql_field_name_with_whitespace(surrealql_backend: SurrealQLBackend):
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
                    field name: value
                condition: sel
        """
            )
        )
        == ["SELECT * FROM <TABLE_NAME> WHERE (type::is::string(field_name) AND string::lowercase(field_name) = 'value');"]
    )


def test_surrealql_value_contains(surrealql_backend: SurrealQLBackend):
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
                    fieldA|contains: valueA
                condition: sel
        """
            )
        )
        == ["SELECT * FROM <TABLE_NAME> WHERE (type::is::string(fieldA) AND string::contains(string::lowercase(fieldA),'valuea'));"]
    )


def test_surrealql_value_startswith(surrealql_backend: SurrealQLBackend):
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
                    fieldA|startswith: valueA
                condition: sel
        """
            )
        )
        == ["SELECT * FROM <TABLE_NAME> WHERE (type::is::string(fieldA) AND string::starts_with(string::lowercase(fieldA),'valuea'));"]
    )


def test_surrealql_value_endswith(surrealql_backend: SurrealQLBackend):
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
                    fieldA|endswith: valueA
                condition: sel
        """
            )
        )
        == ["SELECT * FROM <TABLE_NAME> WHERE (type::is::string(fieldA) AND string::ends_with(string::lowercase(fieldA),'valuea'));"]
    )


def test_surrealql_fts_keywords_str(surrealql_backend: SurrealQLBackend):
    with pytest.raises(Exception) as e:
        surrealql_backend.convert(
            SigmaCollection.from_yaml(
                """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                keywords:
                    - value1
                    - value2
                condition: keywords
        """
            )
        )
    assert (
        str(e.value)
        == "Value-only string expressions (i.e Full Text Search or 'keywords' search) are not supported by the backend."
    )


def test_surrealql_fts_keywords_num(surrealql_backend: SurrealQLBackend):
    with pytest.raises(Exception) as e:
        surrealql_backend.convert(
            SigmaCollection.from_yaml(
                """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                keywords:
                    - 1
                    - 2
                condition: keywords
        """
            )
        )
    assert (
        str(e.value)
        == "Value-only number expressions (i.e Full Text Search or 'keywords' search) are not supported by the backend."
    )


def convert_single(backend: SurrealQLBackend, detection_item: str) -> str:
    return backend.convert(
        SigmaCollection.from_yaml(
            f"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    {detection_item}
                condition: sel
        """
        )
    )[0]


@pytest.mark.parametrize(
    "detection_item,expected",
    [
        ("fieldA: ValueA", "(type::is::string(fieldA) AND string::lowercase(fieldA) = 'valuea')"),
        (
            "fieldA|contains: ValueA",
            "(type::is::string(fieldA) AND string::contains(string::lowercase(fieldA),'valuea'))",
        ),
        (
            "fieldA: 'Val*ue?A'",
            "(type::is::string(fieldA) AND string::matches(fieldA,'(?i)^Val.*ue.A$'))",
        ),
        (
            "fieldA|contains: 'Val*ueA'",
            "(type::is::string(fieldA) AND string::matches(fieldA,'(?i)^.*Val.*ueA.*$'))",
        ),
    ],
)
def test_surrealql_case_insensitive_default(
    surrealql_backend: SurrealQLBackend, detection_item: str, expected: str
):
    assert convert_single(surrealql_backend, detection_item) == (
        f"SELECT * FROM <TABLE_NAME> WHERE {expected};"
    )


@pytest.mark.parametrize(
    "detection_item,expected",
    [
        ("fieldA|cased: ValueA", "fieldA='ValueA'"),
        (
            "fieldA|cased|contains: ValueA",
            "(type::is::string(fieldA) AND string::contains(fieldA,'ValueA'))",
        ),
        (
            "fieldA|cased|startswith: ValueA",
            "(type::is::string(fieldA) AND string::starts_with(fieldA,'ValueA'))",
        ),
        (
            "fieldA|cased|endswith: ValueA",
            "(type::is::string(fieldA) AND string::ends_with(fieldA,'ValueA'))",
        ),
        (
            "fieldA|cased: 'Val*ue?A'",
            "(type::is::string(fieldA) AND string::matches(fieldA,'^Val.*ue.A$'))",
        ),
    ],
)
def test_surrealql_cased(surrealql_backend: SurrealQLBackend, detection_item: str, expected: str):
    assert convert_single(surrealql_backend, detection_item) == (
        f"SELECT * FROM <TABLE_NAME> WHERE {expected};"
    )


def test_surrealql_wildcard_regex_escaping(surrealql_backend: SurrealQLBackend):
    # YAML value C:\\Win\\*.exe's (escaped backslashes, wildcard): regex metacharacters are escaped,
    # backslashes and quotes are escaped again for the SurrealQL string literal.
    assert convert_single(surrealql_backend, r"fieldA: 'C:\\Win\\*.exe''s'") == (
        "SELECT * FROM <TABLE_NAME> WHERE "
        "(type::is::string(fieldA) AND string::matches(fieldA,'(?i)^C:\\\\\\\\Win\\\\\\\\.*\\\\.exe\\'s$'));"
    )


def test_surrealql_quote_escaping(surrealql_backend: SurrealQLBackend):
    assert convert_single(surrealql_backend, "fieldA: \"It's\"") == (
        "SELECT * FROM <TABLE_NAME> WHERE "
        "(type::is::string(fieldA) AND string::lowercase(fieldA) = 'it\\'s');"
    )
