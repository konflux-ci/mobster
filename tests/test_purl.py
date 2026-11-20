import pytest
from packageurl import PackageURL

from mobster.purl import PURL


@pytest.mark.parametrize(
    "value",
    [
        "pkg:rpm/redhat/bash@5.2?arch=x86_64#bin/bash",
        PackageURL.from_string("pkg:rpm/redhat/bash@5.2?arch=x86_64#bin/bash"),
    ],
    ids=["string", "packageurl"],
)
def test_raw(value: str | PackageURL) -> None:
    """Preserve the parsed value and retain supplied PackageURL objects."""
    purl = PURL(value)

    assert purl.raw.to_string() == "pkg:rpm/redhat/bash@5.2?arch=x86_64#bin/bash"
    if isinstance(value, PackageURL):
        assert purl.raw is value


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (
            "pkg:rpm/redhat/bash@5.2?arch=x86_64#bin/bash",
            "pkg:rpm/redhat/bash@5.2",
        ),
        ("pkg:generic/example", "pkg:generic/example"),
    ],
    ids=["full", "minimal"],
)
def test_normalized(value: str, expected: str) -> None:
    """Remove qualifiers and subpath without changing the raw value."""
    purl = PURL(value)

    assert purl.normalized == PackageURL.from_string(expected)
    assert purl.raw.to_string() == value


@pytest.mark.parametrize(
    ("other", "equal"),
    [
        pytest.param("pkg:rpm/redhat/bash@5.2", True, id="identical"),
        pytest.param("pkg:rpm/redhat/bash@5.2?arch=aarch64", True, id="qualifiers"),
        pytest.param("pkg:rpm/redhat/bash@5.2#bin/bash", True, id="subpath"),
        pytest.param("pkg:generic/redhat/bash@5.2", False, id="type"),
        pytest.param("pkg:rpm/fedora/bash@5.2", False, id="namespace"),
        pytest.param("pkg:rpm/redhat/zsh@5.2", False, id="name"),
        pytest.param("pkg:rpm/redhat/bash@5.3", False, id="version"),
        pytest.param("pkg:rpm/bash@5.2", False, id="missing-namespace"),
        pytest.param("pkg:rpm/redhat/bash", False, id="missing-version"),
    ],
)
def test_equality_and_hash(other: str, equal: bool) -> None:
    """Compare normalized fields and give equal PURLs equal hashes."""
    purl = PURL("pkg:rpm/redhat/bash@5.2")
    other_purl = PURL(other)

    assert (purl == other_purl) is equal
    if equal:
        assert hash(purl) == hash(other_purl)


@pytest.mark.parametrize(
    "other",
    [
        None,
        "pkg:rpm/redhat/bash@5.2",
        PackageURL.from_string("pkg:rpm/redhat/bash@5.2"),
    ],
    ids=["none", "string", "packageurl"],
)
def test_equality_with_other_types(other: object) -> None:
    """Only PURL wrappers can compare equal."""
    assert PURL("pkg:rpm/redhat/bash@5.2") != other


def test_invalid_string() -> None:
    """Propagate parsing errors for malformed strings."""
    with pytest.raises(ValueError):
        PURL("not-a-purl")
