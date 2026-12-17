import contextlib
import hashlib
import json
import random as rand
from collections.abc import Callable, Generator
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any
from unittest import TestCase
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
from spdx_tools.spdx.model.actor import Actor, ActorType
from spdx_tools.spdx.model.annotation import Annotation, AnnotationType
from spdx_tools.spdx.model.document import Document
from spdx_tools.spdx.parser.parse_anything import parse_file

from mobster import get_mobster_version
from mobster.cmd.upload.tpa import TPAClient
from mobster.sbom.spdx import SPDXId, get_mobster_tool_string


@pytest.fixture
def tpa_env_vars(monkeypatch: pytest.MonkeyPatch) -> None:
    """
    Set up environment variables needed for TPA commands.
    """
    monkeypatch.setenv("MOBSTER_TPA_SSO_TOKEN_URL", "https://test.token.url")
    monkeypatch.setenv("MOBSTER_TPA_SSO_ACCOUNT", "test-account")
    monkeypatch.setenv("MOBSTER_TPA_SSO_TOKEN", "test-token")


@pytest.fixture
def mock_tpa_client() -> AsyncMock:
    """
    Create a mock TPA client that returns success for uploads.
    """
    mock = AsyncMock(spec=TPAClient)
    mock.upload_sbom = AsyncMock(
        return_value="urn:uuid:12345678-1234-5678-9012-123456789012"
    )
    mock.__aenter__ = AsyncMock(return_value=mock)
    mock.__aexit__ = AsyncMock(return_value=None)
    return mock


@pytest.fixture
def mock_tpa_client_with_http_response() -> AsyncMock:
    """
    Create a mock TPA client that returns HTTP response for delete/download operations.
    """
    mock = AsyncMock(spec=TPAClient)
    mock.upload_sbom = AsyncMock(
        return_value=httpx.Response(
            200, request=httpx.Request("POST", "https://example.com")
        )
    )
    mock.__aenter__ = AsyncMock(return_value=mock)
    mock.__aexit__ = AsyncMock(return_value=None)
    return mock


@pytest.fixture
def mock_sbom_factory() -> Callable[[str, str], MagicMock]:
    """
    Factory for creating mock SBOM objects with consistent structure.
    """

    def create_mock_sbom(sbom_id: str, name: str) -> MagicMock:
        sbom = MagicMock()
        sbom.id = sbom_id
        sbom.name = name
        return sbom

    return create_mock_sbom


def setup_mock_tpa_client_with_context_manager(
    mock_get_client: MagicMock,
    mock_tpa_client: AsyncMock,
) -> None:
    """
    Utility function to setup TPA client mock with async context manager support.
    This eliminates duplication in test setup code.

    Args:
        mock_get_client: The mock for get_tpa_default_client
        mock_tpa_client: The mock TPA client instance
    """
    mock_tpa_client.__aenter__ = AsyncMock(return_value=mock_tpa_client)
    mock_tpa_client.__aexit__ = AsyncMock(return_value=None)

    @contextlib.asynccontextmanager
    async def mock_client_ctx(base_url: str) -> Any:
        yield mock_tpa_client

    mock_get_client.side_effect = mock_client_ctx


@pytest.fixture()
def random() -> None:
    rand.seed(42)


async def awaitable(obj: Any) -> Any:
    return obj


def assert_spdx_sbom(actual: Any, expected: Any) -> None:
    """
    Compare and assert result SPDX SBOM with the expected SBOM, handling
    dynamic fields.

    Args:
        actual (Any): actual generated SBOM dictionary
        expected (Any): expected SBOM dictionary
    """
    actual["creationInfo"]["created"] = expected["creationInfo"]["created"]
    actual["documentNamespace"] = expected["documentNamespace"]

    assert get_mobster_tool_string() in actual["creationInfo"]["creators"]
    # Remove the Tool: Mobster entry from creators, as it's not in the expected result
    actual["creationInfo"]["creators"] = [
        creator
        for creator in actual["creationInfo"]["creators"]
        if "Mobster" not in creator
    ]
    patch_annotation_date(actual, "2025-07-21T08:37:50Z")
    patch_annotation_date(expected, "2025-07-21T08:37:50Z")

    # Verify annotations only if it's expected.
    if "annotations" in expected:
        for annotation in actual["annotations"]:
            if "release_id=" in annotation["comment"]:
                assert annotation["annotator"] == get_mobster_tool_string()
                check_timestamp_isoformat(annotation["annotationDate"])
                break
        else:
            raise AssertionError("release_id not found in annotations.")

        # Remove annotations, which is already verified
        actual.pop("annotations")
        expected.pop("annotations")

    assert actual == expected


def patch_annotation_date(sbom: Any, value: str) -> None:
    """
    Patch the dynamicaly generated annotation date in the SBOM with a fixed value.

    Args:
        sbom (Any): An SBOM dictionary to patch.
        value (str): A fixed date value to set in the SBOM.
    """
    for package in sbom["packages"]:
        for annotation in package.get("annotations", []):
            if "annotationDate" in annotation:
                annotation["annotationDate"] = value


def assert_cdx_sbom(actual: Any, expected: Any) -> None:
    """
    Compare and assert a result CDX SBOM with the expected SBOM, handling
    dynamic fields.

    Args:
        actual (Any): actual generated SBOM dictionary
        expected (Any): expected SBOM dictionary
    """
    actual["serialNumber"] = expected["serialNumber"]
    actual["metadata"]["timestamp"] = expected["metadata"]["timestamp"]

    assert {
        "type": "application",
        "name": "Mobster",
        "version": get_mobster_version(),
    } in actual["metadata"]["tools"]["components"]

    root_bom_ref = actual["metadata"]["component"]["bom-ref"]
    patch_bom_ref(
        actual,
        root_bom_ref,
        expected["metadata"]["component"]["bom-ref"],
    )
    ignored_keys = {"metadata"}

    for key in {*actual.keys(), *expected.keys()}:
        if key in ignored_keys:
            continue
        if isinstance(actual.get(key), list) and isinstance(expected.get(key), list):
            TestCase().assertCountEqual(actual.get(key), expected.get(key))
        else:
            assert actual.get(key) == expected.get(key)


def check_timestamp_isoformat(timestamp: str) -> None:
    """
    Check that the timestamp is ISO8601 compliant (YYYY-MM-DDThh:mm:ssZ).
    Args:
        timestamp (str): timestamp to validate

    Returns:
        Converted datetime object, otherwise ValueError is raised.
    """
    datetime.strptime(timestamp, "%Y-%m-%dT%H:%M:%SZ")


def patch_bom_ref(document: Any, old: str, new: str) -> Any:
    document["metadata"]["component"]["bom-ref"] = new
    for component in document["components"]:
        if component["bom-ref"] == old:
            component["bom-ref"] = new
    for dependency in document["dependencies"]:
        if dependency["ref"] == old:
            dependency["ref"] = new
    return document


def random_digest() -> str:
    """
    Generate a random SHA256 digest.

    Returns:
        str: A properly formatted SHA256 digest string (e.g., 'sha256:abc123...')
    """
    random_bytes = rand.randbytes(32)
    digest_hash = hashlib.sha256(random_bytes).hexdigest()
    return f"sha256:{digest_hash}"


def get_image_spdx_ids_by_digest(sbom: dict[str, Any], digest: str) -> list[str]:
    """Return SPDX IDs of image packages with the requested OCI digest."""
    digest_hash = digest.removeprefix("sha256:")
    return [
        str(package["SPDXID"])
        for package in sbom["packages"]
        if str(package["SPDXID"]).startswith("SPDXRef-image-")
        and any(
            checksum["checksumValue"] == digest_hash
            for checksum in package.get("checksums", [])
        )
    ]


@pytest.fixture(scope="session")
def sample1_parsed_dockerfile() -> dict[str, Any]:
    with open("tests/data/dockerfiles/sample1/parsed.json") as json_file:
        return json.load(json_file)  # type: ignore[no-any-return]


@pytest.fixture(scope="session")
def sample2_parsed_dockerfile() -> dict[str, Any]:
    with open("tests/data/dockerfiles/sample2/parsed.json") as json_file:
        return json.load(json_file)  # type: ignore[no-any-return]


@pytest.fixture(scope="session")
def spdx_sbom_skeleton() -> Generator[dict[str, Any], Any, Any]:
    yield {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "foo",
        "documentNamespace": "https://foo.example.com/bar",
        "creationInfo": {
            "created": "1970-01-01T00:00:00Z",
            "creators": ["Tool: Konflux"],
        },
    }


@dataclass
class GenerateOciImageCommandArgs:
    from_syft: list[Path] | None
    from_hermeto: Path | None
    metadata_path: Path | None
    image_pullspec: str
    image_digest: str
    output: Path | None = None
    contextualize: bool = False
    skip_validation: bool = False
    arch: str | None = None
    build_metadata_path: Path | None = None
    parsed_dockerfile_path: Path | None = None
    base_image_digest_file: Path | None = None
    dockerfile_target: str | None = None
    additional_base_image: list[str] | None = None


@dataclass
class GenerateOciImageTestCase:
    args: GenerateOciImageCommandArgs
    expected_sbom_path: Path


@pytest.fixture()
def test_case_spdx_with_hermeto_and_additional() -> GenerateOciImageTestCase:
    """Test case with SPDX format, hermeto BOM, and additional base images."""
    return GenerateOciImageTestCase(
        args=GenerateOciImageCommandArgs(
            image_pullspec="quay.io/foobar/examplecontainer:v10",
            image_digest="sha256:11111111111111111111111111111111",
            from_syft=[
                Path("tests/sbom/test_merge_data/spdx/syft-sboms/pip-e2e-test.bom.json")
            ],
            from_hermeto=Path("tests/sbom/test_merge_data/spdx/cachi2.bom.json"),
            metadata_path=Path(
                "tests/data/buildprobe_metadata/metadata_multistage_base_with_builder_and_extra.yaml"
            ),
        ),
        expected_sbom_path=Path(
            "tests/sbom/test_oci_generate_data/generated_multistage_base_with_builder_and_extra.spdx.json"
        ),
    )


@pytest.fixture()
def test_case_spdx_with_hermeto_and_content_filtering() -> GenerateOciImageTestCase:
    """Test case with SPDX format, hermeto BOM, and filtering by architecture."""
    return GenerateOciImageTestCase(
        args=GenerateOciImageCommandArgs(
            image_pullspec="quay.io/foobar/examplecontainer:v10",
            image_digest="sha256:11111111111111111111111111111111",
            arch="x86_64",
            from_syft=None,
            from_hermeto=Path(
                "tests/cmd/generate/oci_image/test_hermeto_sbom_filter_data/spdx.bom.json"
            ),
            metadata_path=Path(
                "tests/data/buildprobe_metadata/metadata_multistage_base_with_builder_no_extra.yaml"
            ),
        ),
        expected_sbom_path=Path(
            "tests/cmd/generate/oci_image/test_hermeto_sbom_filter_data/x86_64-spdx.bom.json"
        ),
    )


@pytest.fixture()
def test_case_spdx_without_hermeto_without_additional() -> GenerateOciImageTestCase:
    """Test case with SPDX format, no hermeto BOM, and no additional base images."""
    return GenerateOciImageTestCase(
        args=GenerateOciImageCommandArgs(
            image_pullspec="quay.io/foobar/examplecontainer:v10",
            image_digest="sha256:11111111111111111111111111111111",
            from_syft=[
                Path("tests/sbom/test_merge_data/spdx/syft-sboms/pip-e2e-test.bom.json")
            ],
            from_hermeto=None,
            metadata_path=Path(
                "tests/data/buildprobe_metadata/metadata_single_stage_base_no_builder_no_extra.yaml"
            ),
        ),
        expected_sbom_path=Path(
            "tests/sbom/test_oci_generate_data/generated_single_stage_base_no_builder_no_extra.spdx.json"
        ),
    )


@pytest.fixture()
def test_case_spdx_multiple_syft() -> GenerateOciImageTestCase:
    """
    Test case with SPDX format, multiple syft BOMs, and no base image digest
    content.
    """
    return GenerateOciImageTestCase(
        args=GenerateOciImageCommandArgs(
            image_pullspec="quay.io/foobar/examplecontainer:v10",
            image_digest="sha256:11111111111111111111111111111111",
            metadata_path=Path(
                "tests/data/buildprobe_metadata/metadata_single_stage_base_no_builder_no_extra.yaml"
            ),
            from_syft=[
                Path(
                    "tests/sbom/test_merge_data/spdx/syft-sboms/pip-e2e-test.bom.json"
                ),
                Path("tests/sbom/test_merge_data/spdx/syft-sboms/ubi-micro.bom.json"),
            ],
            from_hermeto=None,
        ),
        expected_sbom_path=Path(
            "tests/sbom/test_oci_generate_data/generated_multiple_syft.spdx.json"
        ),
    )


@pytest.fixture()
def test_case_spdx_from_scratch() -> GenerateOciImageTestCase:
    """Test case with SPDX format, FROM scratch (no base_image in metadata)."""
    return GenerateOciImageTestCase(
        args=GenerateOciImageCommandArgs(
            image_pullspec="quay.io/foobar/examplecontainer:v10",
            image_digest="sha256:11111111111111111111111111111111",
            from_syft=[
                Path("tests/sbom/test_merge_data/spdx/syft-sboms/pip-e2e-test.bom.json")
            ],
            from_hermeto=None,
            metadata_path=Path(
                "tests/data/buildprobe_metadata/metadata_multistage_from_scratch_with_builder_no_extra.yaml"
            ),
        ),
        expected_sbom_path=Path(
            "tests/sbom/test_oci_generate_data/generated_multistage_from_scratch_with_builder_no_extra.spdx.json"
        ),
    )


@pytest.fixture()
def test_case_spdx_from_scratch_single_stage() -> GenerateOciImageTestCase:
    """
    Test case with SPDX format, FROM scratch
    without builder stage (component-only).
    """
    return GenerateOciImageTestCase(
        args=GenerateOciImageCommandArgs(
            image_pullspec="quay.io/foobar/examplecontainer:v10",
            image_digest="sha256:11111111111111111111111111111111",
            from_syft=[
                Path("tests/sbom/test_merge_data/spdx/syft-sboms/pip-e2e-test.bom.json")
            ],
            from_hermeto=None,
            metadata_path=Path(
                "tests/data/buildprobe_metadata/metadata_single_stage_from_scratch_no_builder_no_extra.yaml"
            ),
        ),
        expected_sbom_path=Path(
            "tests/sbom/test_oci_generate_data/generated_single_stage_from_scratch_no_builder_no_extra.spdx.json"
        ),
    )


@pytest.fixture()
def test_case_spdx_with_extra_image() -> GenerateOciImageTestCase:
    """Test case with SPDX format, external image content (COPY --from=image:tag)."""
    return GenerateOciImageTestCase(
        args=GenerateOciImageCommandArgs(
            image_pullspec="quay.io/foobar/examplecontainer:v10",
            image_digest="sha256:11111111111111111111111111111111",
            from_syft=[
                Path("tests/sbom/test_merge_data/spdx/syft-sboms/pip-e2e-test.bom.json")
            ],
            from_hermeto=None,
            metadata_path=Path(
                "tests/data/buildprobe_metadata/metadata_single_stage_base_with_extra_image_no_builder.yaml"
            ),
        ),
        expected_sbom_path=Path(
            "tests/sbom/test_oci_generate_data/generated_single_stage_base_with_extra_image_no_builder.spdx.json"
        ),
    )


@pytest.fixture()
def test_case_cyclonedx_with_additional() -> GenerateOciImageTestCase:
    """Test case with CycloneDX format and additional base images."""
    return GenerateOciImageTestCase(
        args=GenerateOciImageCommandArgs(
            image_pullspec="quay.io/foobar/examplecontainer:v10",
            image_digest="sha256:11111111111111111111111111111111",
            metadata_path=Path(
                "tests/data/buildprobe_metadata/metadata_single_stage_base_and_extra_image_no_builder.yaml"
            ),
            from_syft=[
                Path(
                    "tests/sbom/test_merge_data/cyclonedx/syft-sboms/pip-e2e-test.bom.json"
                )
            ],
            from_hermeto=None,
        ),
        expected_sbom_path=Path(
            "tests/sbom/test_oci_generate_data/generated_single_stage_base_and_extra_image_no_builder.cdx.json"
        ),
    )


@dataclass
class EnrichCommandArgs:
    sbom: Path
    enrichment_file: Path
    output: Path | None


@dataclass
class EnrichTestCase:
    args: EnrichCommandArgs
    expected_sbom_path: Path


@pytest.fixture()
def test_case_enrich_cdx_with_owasp() -> EnrichTestCase:
    """Test case with SPDX format to enrich"""
    return EnrichTestCase(
        args=EnrichCommandArgs(
            sbom=Path("tests/sbom/test_enrich_data/llm_compress_cdx.json"),
            enrichment_file=Path(
                "tests/sbom/test_enrich_data/tinyllama_owasp_cdx.json"
            ),
            output=Path("tests/sbom/test_enrich_data/enriched_sbom_test.json"),
        ),
        expected_sbom_path=Path("tests/sbom/test_enrich_data/enriched_sbom_cdx.json"),
    )


@pytest.fixture(scope="session")
def spdx_parent_sbom_bytes() -> bytes:
    with open(
        "tests/sbom/test_oci_generate_data/contextual/fake_parent_sbom/parent_sbom.spdx.json",
        "rb",
    ) as sbom_file:
        return sbom_file.read()


@pytest.fixture(scope="session")
def inspected_parent_multiarch() -> bytes:
    with open(
        "tests/sbom/test_oci_generate_data/contextual/fake_image_inspect/inspect_multiarch.json",
        "rb",
    ) as inspect_file:
        return inspect_file.read()


@pytest.fixture(scope="session")
def inspected_parent_singlearch() -> bytes:
    with open(
        "tests/sbom/test_oci_generate_data/contextual/fake_image_inspect/inspect_singlearch.json",
        "rb",
    ) as inspect_file:
        return inspect_file.read()


@pytest.fixture(scope="session")
def spdx_parent_sbom() -> Document:
    return parse_file(
        "tests/sbom/test_oci_generate_data/contextual/fake_parent_sbom/parent_sbom_legacy_with_builder.spdx.json"
    )


@pytest.fixture(scope="session")
def spdx_parent_sbom_builder_removed() -> Document:
    return parse_file(
        "tests/sbom/test_oci_generate_data/contextual/fake_parent_sbom/parent_sbom_legacy_builder_removed.spdx.json"
    )


def create_annotation_with_spdx_id(spdx_id: SPDXId) -> Annotation:
    """Create an annotation with a specific SPDX ID."""
    return Annotation(
        spdx_id,
        AnnotationType.OTHER,
        Actor(ActorType.TOOL, "test"),
        datetime.now(),
        "test comment",
    )
