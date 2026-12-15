import datetime
import json
import logging
from argparse import ArgumentError
from pathlib import Path
from typing import Any, Literal
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from _pytest.logging import LogCaptureFixture
from cyclonedx.model.bom import Bom
from cyclonedx.model.bom_ref import BomRef
from cyclonedx.model.component import Component, ComponentType
from cyclonedx.model.dependency import Dependency
from pytest_lazy_fixtures import lf
from spdx_tools.spdx.model.document import CreationInfo, Document
from spdx_tools.spdx.model.package import Package

from mobster.cmd.enrich import EnrichCommand
from mobster.cmd.generate.oci_image import GenerateOciImageCommand
from mobster.cmd.generate.oci_image.metadata import SBOMMetadata
from mobster.error import ContextualWorkflowError, SBOMError
from mobster.image import Image
from mobster.sbom.cyclonedx_wrapper import CycloneDX1BomWrapper
from tests.conftest import (
    EnrichTestCase,
    GenerateOciImageTestCase,
    assert_cdx_sbom,
    assert_spdx_sbom,
    get_image_spdx_ids_by_digest,
)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "test_case",
    [
        lf("test_case_spdx_with_hermeto_and_additional"),
        lf("test_case_spdx_with_hermeto_and_content_filtering"),
        lf("test_case_spdx_without_hermeto_without_additional"),
        lf("test_case_spdx_multiple_syft"),
        lf("test_case_spdx_from_scratch"),
        lf("test_case_spdx_from_scratch_single_stage"),
        lf("test_case_spdx_with_extra_image"),
        lf("test_case_cyclonedx_with_additional"),
    ],
)
async def test_GenerateOciImageCommand_execute(
    test_case: GenerateOciImageTestCase,
) -> None:
    command = GenerateOciImageCommand(test_case.args)

    with open(test_case.expected_sbom_path) as expected_file_stream:
        expected_sbom = json.load(expected_file_stream)

    def compare_sbom_dicts(actual: dict[str, Any], expected: dict[str, Any]) -> None:
        if "spdxVersion" in actual and "spdxVersion" in expected:
            return assert_spdx_sbom(actual, expected)
        return assert_cdx_sbom(actual, expected)

    sbom = await command.execute()
    sbom_dict = await GenerateOciImageCommand.dump_sbom_to_dict(sbom)

    compare_sbom_dicts(sbom_dict, expected_sbom)


@pytest.mark.parametrize(
    ["file_content", "description"],
    [
        (None, "non-existent file"),
        ("", "empty file"),
        ("{{invalid yaml: [", "invalid yaml"),
        ("builder_base_images: invalid\n", "wrong schema"),
    ],
)
def test_load_metadata_fallback(
    tmp_path: Path,
    file_content: str | None,
    description: str,
) -> None:
    """Test that _load_metadata falls back gracefully on bad input."""
    metadata_path = tmp_path / "metadata.yaml"
    if file_content is not None:
        metadata_path.write_text(file_content)

    args = MagicMock()
    args.metadata_path = metadata_path
    command = GenerateOciImageCommand(args)
    command._load_metadata()
    assert command._metadata is None, f"Expected fallback for: {description}"


@pytest.mark.asyncio
async def test_GenerateOciImageCommand_execute_cannot_contextualize_cyclonedx(
    test_case_cyclonedx_with_additional: GenerateOciImageTestCase,
) -> None:
    test_case_cyclonedx_with_additional.args.contextualize = True
    command = GenerateOciImageCommand(test_case_cyclonedx_with_additional.args)
    with pytest.raises(
        ArgumentError,
        match="--contextualize is only allowed when processing SPDX format",
    ):
        await command.execute()


@pytest.mark.asyncio
@patch("mobster.cmd.generate.oci_image.extend_sbom_with_image_reference")
@patch("mobster.cmd.generate.oci_image.load_file_to_sbom")
async def test_GenerateOciImageCommand_execute_handle_pullspec(
    mock_load_sbom: MagicMock,
    mock_extend_sbom: AsyncMock,
) -> None:
    mock_load_sbom.return_value = {"spdxVersion": "SPDX-2.3"}

    args = MagicMock()
    args.from_syft = [Path("foo")]
    args.from_hermeto = None
    args.image_pullspec = "foo:v1"
    args.image_digest = "sha256:" + "a" * 64
    args.arch = "amd64"
    args.metadata_path = None
    args.parsed_dockerfile_path = None
    command = GenerateOciImageCommand(args)
    await command.execute()
    mock_extend_sbom.assert_awaited_once_with(
        mock_load_sbom.return_value,
        Image("foo", args.image_digest, tag="v1", arch="amd64"),
        is_builder_image=False,
    )


@pytest.mark.asyncio
@patch("mobster.sbom.load.load_file_to_dict")
async def test_GenerateOciImageCommand_execute_unknown_sbom(
    mock_load_sbom: MagicMock,
) -> None:
    args = MagicMock()
    mock_load_sbom.return_value = {"foo": "bar"}
    args.from_syft = [Path("foo")]
    args.from_hermeto = None
    args.image_pullspec = None
    args.image_digest = None
    args.metadata_path = None
    args.parsed_dockerfile_path = None
    command = GenerateOciImageCommand(args)
    with pytest.raises(SBOMError):
        await command.execute()


@pytest.mark.asyncio
@pytest.mark.parametrize(["save_file"], [(None,), (Path("foo"),)])
@patch("mobster.cmd.generate.oci_image.open")
@patch("mobster.cmd.generate.oci_image.print")
@patch("mobster.cmd.generate.oci_image.GenerateOciImageCommand.dump_sbom_to_dict")
async def test_GenerateOciImageCommand_save(
    mock_dump_sbom_to_dict: AsyncMock,
    mock_print: MagicMock,
    mock_open: MagicMock,
    save_file: Path | None,
) -> None:
    mock_dump_sbom_to_dict.return_value = {}
    args = MagicMock()
    args.output = save_file
    command = GenerateOciImageCommand(args)
    await command.save()
    mock_dump_sbom_to_dict.assert_awaited_once()
    if save_file:
        mock_open.assert_called_once_with(save_file, "w", encoding="utf-8")
    else:
        mock_print.assert_called_once()


@pytest.mark.asyncio
@patch("mobster.cmd.generate.oci_image.LOGGER")
async def test_GenerateOciImageCommand__soft_validate_content_spdx(
    mock_logger: MagicMock,
) -> None:
    command = GenerateOciImageCommand(MagicMock())
    command._content = Document(
        creation_info=CreationInfo(
            spdx_version="SPDX-2.3",
            spdx_id="SPDXRef-DOCUMENT",
            name="foo",
            document_namespace="https://foo.bar/example",
            created=datetime.datetime(1970, 1, 1),
            creators=[],
        ),
        packages=[
            Package("a", "b", "c", file_name="/foo.bar"),
            Package("b", "c", "d", file_name="/var/foo.spam"),
        ],
    )
    await command._soft_validate_content()
    mock_logger.warning.assert_called()


@pytest.mark.asyncio
@patch("mobster.cmd.generate.oci_image.LOGGER")
async def test_GenerateOciImageCommand__soft_validate_content_cdx(
    mock_logger: MagicMock,
) -> None:
    cdx_sbom_object = Bom(
        components=[
            Component(name="a", type=ComponentType.APPLICATION, bom_ref=BomRef("a"))
        ],
        dependencies=[
            Dependency(ref=BomRef("a"), dependencies=[Dependency(ref=BomRef("b"))])
        ],
    )
    command = GenerateOciImageCommand(MagicMock())
    command._content = CycloneDX1BomWrapper(sbom=cdx_sbom_object)
    await command._soft_validate_content()
    mock_logger.warning.assert_called()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ["syft_boms", "hermeto_bom", "image_pullspec", "metadata_path", "expected_action"],
    [
        # no SBOMs
        (None, None, None, None, "raise_error"),
        # single syft
        ([Path("syft.json")], None, None, None, "load_syft"),
        # multiple syft
        ([Path("syft1.json"), Path("syft2.json")], None, None, None, "merge"),
        # syft + hermeto
        ([Path("syft.json")], Path("hermeto.json"), None, None, "merge"),
        # multiple syft + hermeto
        (
            [Path("syft1.json"), Path("syft2.json")],
            Path("hermeto.json"),
            None,
            None,
            "merge",
        ),
        # only hermeto
        (None, Path("hermeto.json"), None, None, "load_hermeto"),
        (None, None, "foo:latest", None, "scan_syft"),
        # metadata, no images
        (None, None, "foo:latest", Path("metadata.yaml"), "scan_syft_metadata"),
        # metadata, syft image
        ([Path("syft.json")], None, None, Path("metadata.yaml"), "load_syft"),
        # metadata, hermeto image
        (None, Path("hermeto.json"), None, Path("metadata.yaml"), "load_hermeto"),
        # metadata, hermeto + spdx images
        (
            [Path("syft.json")],
            Path("hermeto.json"),
            None,
            Path("metadata.yaml"),
            "merge",
        ),
    ],
)
@patch("mobster.cmd.generate.oci_image.GenerateOciImageCommand._load_metadata")
@patch("mobster.cmd.generate.oci_image.syft.scan_image")
@patch(
    "mobster.cmd.generate.oci_image.GenerateOciImageCommand._load_and_filter_hermeto_sbom"
)
@patch("mobster.cmd.generate.oci_image.load_dict_to_sbom")
@patch("mobster.cmd.generate.oci_image.load_file_to_sbom")
@patch("mobster.utils.load_file_to_dict")
@patch("mobster.cmd.generate.oci_image.merge_sboms")
async def test_GenerateOciImageCommand__handle_bom_inputs(
    mock_merge: MagicMock,
    mock_load_file_to_dict: MagicMock,
    mock_load_file_to_sbom: MagicMock,
    mock_load_dict_to_sbom: MagicMock,
    mock_load_hermeto_sbom: AsyncMock,
    mock_syft_scan: AsyncMock,
    mock_load_metadata: MagicMock,
    syft_boms: list[Path],
    hermeto_bom: Path | None,
    image_pullspec: str | None,
    metadata_path: str | None,
    expected_action: Literal["raise_error", "load_syft", "load_hermeto", "merge"],
) -> None:
    command = GenerateOciImageCommand(MagicMock())
    command.cli_args.from_hermeto = hermeto_bom
    command.cli_args.from_syft = syft_boms
    command.cli_args.image_pullspec = image_pullspec
    command.cli_args.metadata_path = metadata_path

    mock_syft_data = MagicMock(name="syft_data")
    mock_hermeto_data = MagicMock(name="hermeto_data")
    mock_merged_data = MagicMock(name="merged_data")

    mock_load_file_to_dict.return_value = mock_syft_data
    mock_load_file_to_sbom.return_value = mock_syft_data
    mock_load_dict_to_sbom.side_effect = lambda sbom, append_mobster=False: sbom
    mock_load_hermeto_sbom.return_value = mock_hermeto_data
    mock_merge.return_value = mock_merged_data

    def mock_metadata() -> None:
        command._metadata = SBOMMetadata.model_validate(
            {
                "image": {
                    "pullspec": "foo.io/bar:latest",
                    "digest": "bar:12345678901234567890123456789012",
                },
                "builder_base_images": [],
                "extra_images": [],
            }
        )

    mock_load_metadata.side_effect = mock_metadata

    if expected_action == "raise_error":
        with pytest.raises(ArgumentError):
            await command._handle_bom_inputs()
    else:
        result = await command._handle_bom_inputs()

        if expected_action == "load_syft":
            assert syft_boms is not None
            assert hermeto_bom is None
            mock_load_file_to_sbom.assert_called_once()
            assert result == mock_syft_data
            mock_merge.assert_not_called()

        elif expected_action == "load_hermeto":
            assert hermeto_bom is not None
            assert syft_boms is None
            mock_load_hermeto_sbom.assert_awaited_once()
            mock_load_dict_to_sbom.assert_called_once()
            assert result == mock_hermeto_data
            mock_merge.assert_not_called()

        elif expected_action == "merge":
            syft_boms_dict = [mock_syft_data for _ in syft_boms]
            hermeto_bom_dict = mock_hermeto_data if hermeto_bom else None

            mock_merge.assert_called_once_with(syft_boms_dict, hermeto_bom_dict)
            assert result == mock_merged_data
            mock_load_file_to_dict.assert_called()
            if hermeto_bom:
                mock_load_hermeto_sbom.assert_awaited_once()

        elif expected_action == "scan_syft":
            mock_syft_scan.assert_awaited_once_with(image_pullspec)
            mock_load_file_to_sbom.assert_not_called()
            mock_load_file_to_dict.assert_not_called()
            mock_merge.assert_not_called()

        elif expected_action == "scan_syft_metadata":
            mock_syft_scan.assert_awaited_once_with(image_pullspec)
            mock_load_file_to_sbom.assert_not_called()
            mock_load_file_to_dict.assert_not_called()
            mock_merge.assert_not_called()


@pytest.mark.asyncio
@patch("mobster.cmd.generate.oci_image.download_parent_image_sbom")
async def test_GenerateOciImageCommand__execute_contextual_workflow_no_downloaded_sbom(
    mock_download_sbom: AsyncMock,
) -> None:
    mock_download_sbom.return_value = None
    component_sbom = MagicMock()
    command = GenerateOciImageCommand(MagicMock(from_hermeto=None))
    with pytest.raises(ContextualWorkflowError):
        await command._execute_contextual_workflow(
            component_sbom, Image("foo", "sha256:1"), "bar", None
        )


@pytest.mark.asyncio
@patch(
    "mobster.cmd.generate.oci_image.GenerateOciImageCommand.execute_builder_contextualization"
)
@patch(
    "mobster.cmd.generate.oci_image.GenerateOciImageCommand.execute_parent_contextualization"
)
async def test__execute_contextual_workflow_capo_metadata_missing(
    mock_parent_ctx: AsyncMock,
    mock_builder_ctx: MagicMock,
    tmp_path: Path,
    caplog: LogCaptureFixture,
) -> None:
    missing_metadata = tmp_path / "nonexistent.json"

    command = GenerateOciImageCommand(MagicMock(from_hermeto=None))
    command._metadata = MagicMock()

    with caplog.at_level(logging.WARNING):
        with pytest.raises(
            ContextualWorkflowError, match="Cannot load builder metadata"
        ):
            await command._execute_contextual_workflow(
                component_sbom_doc=MagicMock(spec=Document),
                parent_image_ref=Image("parent", "sha256:1"),
                arch="amd64",
                build_metadata_path=missing_metadata,
            )

    mock_parent_ctx.assert_not_awaited()
    mock_builder_ctx.assert_not_called()
    assert any("Cannot load builder metadata" in msg for msg in caplog.messages)


@pytest.mark.asyncio
@patch(
    "mobster.cmd.generate.oci_image.GenerateOciImageCommand.execute_builder_contextualization"
)
@patch(
    "mobster.cmd.generate.oci_image.GenerateOciImageCommand.execute_parent_contextualization"
)
async def test__execute_contextual_workflow_happy_path(
    mock_parent_ctx: AsyncMock,
    mock_builder_ctx: MagicMock,
    tmp_path: Path,
) -> None:
    parent_ctx_sbom = MagicMock(spec=Document)
    mock_parent_ctx.return_value = parent_ctx_sbom
    builder_ctx_sbom = MagicMock(spec=Document)
    mock_builder_ctx.return_value = builder_ctx_sbom

    metadata_file = tmp_path / "metadata.json"
    metadata_file.write_text(
        '{"packages": [{"purl": "pkg:rpm/rhel/glibc@2.34", '
        '"origin_type": "builder", '
        '"pullspec": "registry.example.com/ubi@sha256:abc123"}]}'
    )

    command = GenerateOciImageCommand(MagicMock(from_hermeto=None))
    command._metadata = MagicMock(
        extra_images=[MagicMock()],
        builder_base_images=[MagicMock()],
    )

    result = await command._execute_contextual_workflow(
        component_sbom_doc=MagicMock(spec=Document),
        parent_image_ref=Image("parent", "sha256:1"),
        arch="amd64",
        build_metadata_path=metadata_file,
    )
    assert result is builder_ctx_sbom
    mock_parent_ctx.assert_awaited_once()
    mock_builder_ctx.assert_called_once()


@pytest.mark.asyncio
@patch(
    "mobster.cmd.generate.oci_image.GenerateOciImageCommand.execute_builder_contextualization"
)
@patch(
    "mobster.cmd.generate.oci_image.GenerateOciImageCommand.execute_parent_contextualization"
)
async def test__execute_contextual_workflow_multistage_empty_packages(
    mock_parent_ctx: AsyncMock,
    mock_builder_ctx: MagicMock,
    tmp_path: Path,
    caplog: LogCaptureFixture,
) -> None:
    parent_ctx_sbom = MagicMock(spec=Document)
    mock_parent_ctx.return_value = parent_ctx_sbom
    builder_ctx_sbom = MagicMock(spec=Document)
    mock_builder_ctx.return_value = builder_ctx_sbom

    metadata_file = tmp_path / "metadata.json"
    metadata_file.write_text('{"packages": []}')

    command = GenerateOciImageCommand(MagicMock(from_hermeto=None))
    command._metadata = MagicMock(
        extra_images=[MagicMock()],
        builder_base_images=[MagicMock()],
    )

    result = await command._execute_contextual_workflow(
        component_sbom_doc=MagicMock(spec=Document),
        parent_image_ref=Image("parent", "sha256:1"),
        arch="amd64",
        build_metadata_path=metadata_file,
    )
    assert result is parent_ctx_sbom
    assert "multistage build but no builder packages" in caplog.text
    mock_parent_ctx.assert_awaited_once()
    mock_builder_ctx.assert_not_called()


@pytest.mark.asyncio
@patch(
    "mobster.cmd.generate.oci_image.GenerateOciImageCommand.execute_builder_contextualization"
)
@patch(
    "mobster.cmd.generate.oci_image.GenerateOciImageCommand.execute_parent_contextualization"
)
async def test__execute_contextual_workflow_no_build_metadata_path_multistage(
    mock_parent_ctx: AsyncMock,
    mock_builder_ctx: MagicMock,
    caplog: LogCaptureFixture,
) -> None:
    parent_ctx_sbom = MagicMock(spec=Document)
    mock_parent_ctx.return_value = parent_ctx_sbom
    builder_ctx_sbom = MagicMock(spec=Document)
    mock_builder_ctx.return_value = builder_ctx_sbom

    command = GenerateOciImageCommand(MagicMock(from_hermeto=None))
    command._metadata = MagicMock(
        extra_images=[MagicMock()],
        builder_base_images=[MagicMock()],
    )

    with caplog.at_level(logging.WARNING):
        result = await command._execute_contextual_workflow(
            component_sbom_doc=MagicMock(spec=Document),
            parent_image_ref=Image("parent", "sha256:1"),
            arch="amd64",
            build_metadata_path=None,
        )
    assert result is parent_ctx_sbom
    assert "multistage but no --build-metadata-path provided" in caplog.text
    assert "contextualization is very likely INCOMPLETE" in caplog.text
    mock_parent_ctx.assert_awaited_once()
    mock_builder_ctx.assert_not_called()


@pytest.mark.asyncio
@patch(
    "mobster.cmd.generate.oci_image.GenerateOciImageCommand._execute_contextual_workflow"
)
async def test_GenerateOciImageCommand__assess_and_dispatch_contextual_workflow(
    mock_execute_contextual: AsyncMock,
) -> None:
    command = GenerateOciImageCommand(MagicMock())
    command.cli_args.contextualize = True
    await command._assess_and_dispatch_contextual_workflow(
        MagicMock(spec=Document),
        Image("foo:latest", "sha256:1"),
        "amd64",
    )
    mock_execute_contextual.assert_awaited_once()


@pytest.mark.asyncio
@patch(
    "mobster.cmd.generate.oci_image.GenerateOciImageCommand._execute_contextual_workflow"
)
async def test_GenerateOciImageCommand__assess_and_dispatch_contextual_workflow_fail(
    mock_execute_contextual: AsyncMock, caplog: LogCaptureFixture
) -> None:
    command = GenerateOciImageCommand(MagicMock())
    command.cli_args.contextualize = True
    mock_execute_contextual.side_effect = ValueError("error")
    await command._assess_and_dispatch_contextual_workflow(
        MagicMock(spec=Document),
        Image("foo:latest", "sha256:1"),
        "amd64",
    )
    mock_execute_contextual.assert_awaited_once()
    assert caplog.messages[-1] == "Contextual SBOM workflow failed: ValueError: error"


@pytest.mark.asyncio
@patch(
    "mobster.cmd.generate.oci_image.GenerateOciImageCommand._execute_contextual_workflow"
)
async def test_assess_contextual_workflow_logs_all_exception_messages(
    mock_execute_contextual: AsyncMock, caplog: LogCaptureFixture
) -> None:
    """Log the complete nested exception chain as one log message."""
    try:
        try:
            raise ValueError("root error")
        except ValueError as root_error:
            raise SBOMError("contextualization error") from root_error
    except SBOMError as contextualization_error:
        nested_error = RuntimeError("workflow error")
        nested_error.__cause__ = contextualization_error

    command = GenerateOciImageCommand(MagicMock())
    command.cli_args.contextualize = True
    mock_execute_contextual.side_effect = nested_error

    await command._assess_and_dispatch_contextual_workflow(
        MagicMock(spec=Document),
        Image("foo:latest", "sha256:1"),
        "amd64",
    )

    mock_execute_contextual.assert_awaited_once()
    assert caplog.messages[-1] == (
        "Contextual SBOM workflow failed: ValueError: root error\\n"
        "\\nThe above exception was the direct cause of the following exception:\\n"
        "\\nmobster.error.SBOMError: contextualization error\\n"
        "\\nThe above exception was the direct cause of the following exception:\\n"
        "\\nRuntimeError: workflow error"
    )


@pytest.mark.asyncio
@patch(
    "mobster.cmd.generate.oci_image.GenerateOciImageCommand._assess_and_dispatch_contextual_workflow"
)
@patch("mobster.cmd.generate.oci_image.extend_sbom_with_base_images")
@patch("mobster.cmd.generate.oci_image.get_base_images_refs_from_dockerfile")
@patch("mobster.cmd.generate.oci_image.load_file_to_sbom")
@patch("mobster.cmd.generate.oci_image.extend_sbom_with_image_reference")
async def test_execute_deprecated_path_no_attribute_error(
    mock_extend_image: AsyncMock,
    mock_load_sbom: MagicMock,
    mock_get_base_refs: AsyncMock,
    mock_extend_base: AsyncMock,
    mock_assess_dispatch: AsyncMock,
    tmp_path: Path,
) -> None:
    """Regression: when metadata is None (deprecated dockerfile-json path),
    contextualization should not be attempted anymore."""
    mock_load_sbom.return_value = {"spdxVersion": "SPDX-2.3"}
    mock_get_base_refs.return_value = ["registry.example.com/ubi:latest"]

    parsed_df = tmp_path / "parsed.json"
    parsed_df.write_text('{"Stages": []}')

    args = MagicMock()
    args.from_syft = [Path("foo")]
    args.from_hermeto = None
    args.image_pullspec = "foo:v1"
    args.image_digest = "sha256:" + "a" * 64
    args.metadata_path = None
    args.parsed_dockerfile_path = parsed_df
    args.additional_base_image = []
    args.contextualize = True
    args.skip_validation = True

    command = GenerateOciImageCommand(args)
    await command.execute()

    mock_assess_dispatch.assert_not_awaited()


@pytest.mark.asyncio
async def test_additional_base_image_merges_with_metadata_extra_images(
    test_case_spdx_with_extra_image: GenerateOciImageTestCase,
) -> None:
    """Verify that --additional-base-image entries and metadata extra_images
    both appear in the final SBOM."""
    cli_image_ref = "quay.io/extra/tooling:v1@sha256:aabbccddaabbccddaabbccddaabbccdd"
    test_case_spdx_with_extra_image.args.additional_base_image = [cli_image_ref]

    command = GenerateOciImageCommand(test_case_spdx_with_extra_image.args)
    sbom = await command.execute()
    sbom_dict = await GenerateOciImageCommand.dump_sbom_to_dict(sbom)

    purls = {
        ref["referenceLocator"]
        for pkg in sbom_dict.get("packages", [])
        for ref in pkg.get("externalRefs", [])
        if ref.get("referenceType") == "purl"
    }

    assert any("quay.io/ubi9" in p for p in purls), (
        "Extra image from metadata not found in SBOM"
    )
    assert any("quay.io/extra/tooling" in p for p in purls), (
        "Additional base image from CLI not found in SBOM"
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "metadata_path",
    [
        pytest.param(
            Path(
                "tests/data/buildprobe_metadata/"
                "metadata_multistage_same_repo_tag_different_digests.yaml"
            ),
            id=(
                "Builder and parent use the same repository and tag but point to "
                "different digests."
            ),
        ),
        pytest.param(
            Path(
                "tests/data/buildprobe_metadata/"
                "metadata_multistage_same_repo_tag_missing_builder_digest.yaml"
            ),
            id=(
                "Builder and parent use the same repository and tag. The builder "
                "reference has no digest and resolves differently from the parent."
            ),
        ),
    ],
)
async def test_mobster_preserves_same_repo_tag_images_with_distinct_digests(
    test_case_spdx_without_hermeto_without_additional: GenerateOciImageTestCase,
    metadata_path: Path,
) -> None:
    """The builder and parent share the same repository and tag.

    Keep them distinct when their resolved digests differ.
    """
    builder_base_digest = "sha256:" + "a" * 64
    parent_digest = "sha256:" + "b" * 64
    test_case_spdx_without_hermeto_without_additional.args.metadata_path = metadata_path

    sbom = await GenerateOciImageCommand(
        test_case_spdx_without_hermeto_without_additional.args
    ).execute()
    sbom_dict = await GenerateOciImageCommand.dump_sbom_to_dict(sbom)

    builder_base_image_ids = get_image_spdx_ids_by_digest(
        sbom_dict, builder_base_digest
    )
    parent_image_ids = get_image_spdx_ids_by_digest(sbom_dict, parent_digest)
    assert len(builder_base_image_ids) == 1, "Builder base image was not found"
    assert len(parent_image_ids) == 1, "Parent image was not found"
    builder_base_image_id = builder_base_image_ids[0]
    parent_image_id = parent_image_ids[0]

    descendant_of_relationship = next(
        (
            relationship
            for relationship in sbom_dict["relationships"]
            if relationship["relationshipType"] == "DESCENDANT_OF"
            and relationship["relatedSpdxElement"] == parent_image_id
        ),
        None,
    )
    assert descendant_of_relationship is not None, (
        "DESCENDANT_OF relationship between component and parent image was not found"
    )
    component_id = descendant_of_relationship["spdxElementId"]
    assert {
        "spdxElementId": builder_base_image_id,
        "relationshipType": "BUILD_TOOL_OF",
        "relatedSpdxElement": component_id,
    } in sbom_dict["relationships"], (
        "BUILD_TOOL_OF relationship between builder base image and component "
        "was not found"
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    [
        "metadata_path",
        "expected_image_package_count_for_builder_digest",
        "builder_matches_parent",
    ],
    [
        pytest.param(
            Path(
                "tests/data/buildprobe_metadata/"
                "metadata_multistage_same_digest_different_tags.yaml"
            ),
            1,
            True,
            id=(
                "Builder and parent use the same image, but referenced under "
                "different tags. The builder reference in the Containerfile "
                "omits the digest but still resolves during build to the "
                "parent's digest. This results in a shared image package in "
                "the SBOM."
            ),
        ),
        pytest.param(
            Path(
                "tests/data/buildprobe_metadata/"
                "metadata_multistage_same_digest_same_repo_tag.yaml"
            ),
            1,
            True,
            id=(
                "Builder and parent use the same image, but only the parent "
                "reference in the Containerfile includes a digest. The builder "
                "resolves to the same digest as parent during the build. They "
                "represent the same image, resulting in a single image package "
                "in the SBOM."
            ),
        ),
        pytest.param(
            Path(
                "tests/data/buildprobe_metadata/"
                "metadata_multistage_same_digest_different_tags_qualified.yaml"
            ),
            1,
            True,
            id=(
                "Builder and parent use the same image, but referenced under "
                "different tags. Both digests are present in the Containerfile "
                "references. Images with different tags point to the same "
                "digest, resulting in a shared image package in the SBOM."
            ),
        ),
        pytest.param(
            Path(
                "tests/data/buildprobe_metadata/"
                "metadata_multistage_same_digest_same_repo_tag_qualified.yaml"
            ),
            1,
            True,
            id=(
                "Builder and parent use the same fully qualified reference in the "
                "Containerfile, resulting in a single image package in the SBOM."
            ),
        ),
        pytest.param(
            Path(
                "tests/data/buildprobe_metadata/"
                "metadata_multistage_same_digest_different_repositories.yaml"
            ),
            2,
            False,
            id=(
                "Builder and parent point to the same digest but use different "
                "repositories, resulting in separate image packages in the SBOM."
            ),
        ),
    ],
)
async def test_mobster_preserves_image_identity_and_roles(
    test_case_spdx_without_hermeto_without_additional: GenerateOciImageTestCase,
    metadata_path: Path,
    expected_image_package_count_for_builder_digest: int,
    builder_matches_parent: bool,
) -> None:
    """
    Preserve builder and parent roles for references with a shared digest.

    Images from the same repository are merged when their resolved digest is the
    same. Images from different repositories remain distinct.
    """
    builder_digest = "sha256:" + "a" * 64
    test_case_spdx_without_hermeto_without_additional.args.metadata_path = metadata_path

    sbom = await GenerateOciImageCommand(
        test_case_spdx_without_hermeto_without_additional.args
    ).execute()
    sbom_dict = await GenerateOciImageCommand.dump_sbom_to_dict(sbom)

    builder_image_ids = get_image_spdx_ids_by_digest(sbom_dict, builder_digest)
    assert len(builder_image_ids) == expected_image_package_count_for_builder_digest, (
        "Expected "
        f"{expected_image_package_count_for_builder_digest} image package(s) "
        f"with the builder digest, found {len(builder_image_ids)}"
    )
    descendant_relationships = [
        relationship
        for relationship in sbom_dict["relationships"]
        if relationship["relationshipType"] == "DESCENDANT_OF"
    ]
    assert len(descendant_relationships) == 1, (
        "Expected one DESCENDANT_OF relationship from the component to the parent image"
    )
    descendant_relationship = descendant_relationships[0]
    builder_relationships = [
        relationship
        for relationship in sbom_dict["relationships"]
        if relationship["relationshipType"] == "BUILD_TOOL_OF"
        and relationship["spdxElementId"] in builder_image_ids
    ]
    assert len(builder_relationships) == 1, (
        "Expected one BUILD_TOOL_OF relationship from the builder image to the "
        "component"
    )
    builder_relationship = builder_relationships[0]

    assert (
        builder_relationship["relatedSpdxElement"]
        == descendant_relationship["spdxElementId"]
    ), "BUILD_TOOL_OF relationship does not point to the component"

    builder_image_id = builder_relationship["spdxElementId"]
    parent_image_id = descendant_relationship["relatedSpdxElement"]
    if builder_matches_parent:
        assert builder_image_id == parent_image_id, (
            "Builder and parent resolve to the same image but are separate SBOM "
            "packages"
        )
    else:
        assert builder_image_id != parent_image_id, (
            "Builder and parent use distinct repositories but were merged into one "
            "SBOM package"
        )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "test_case",
    [
        lf("test_case_enrich_cdx_with_owasp"),
    ],
)
@patch("mobster.cmd.enrich")
async def test_EnrichCommand_execute(
    mock_enrich: MagicMock,
    test_case: EnrichTestCase,  # pylint: disable=unused-argument
) -> None:
    command = EnrichCommand(test_case.args)

    sbom = await command.execute()
    sbom_dict = await EnrichCommand.dump_sbom_to_dict(sbom)

    with open(test_case.expected_sbom_path) as expected_file_stream:
        expected_sbom = json.load(expected_file_stream)

    root_bom_ref = sbom_dict["components"][0]["bom-ref"]
    expected_sbom["components"][0]["bom-ref"] = root_bom_ref
    ignored_keys = {"metadata"}

    for key in {*sbom_dict.keys(), *expected_sbom.keys()}:
        if key in ignored_keys:
            continue

        assert sbom_dict.get(key) == expected_sbom.get(key)
