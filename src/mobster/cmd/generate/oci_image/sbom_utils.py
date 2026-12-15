"""Module for augmenting the oci-image SBOM with information from various sources"""

import json
import logging
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cyclonedx.model import Property
from cyclonedx.model.component import Component
from spdx_tools.spdx.model.actor import Actor, ActorType
from spdx_tools.spdx.model.annotation import Annotation, AnnotationType
from spdx_tools.spdx.model.document import Document
from spdx_tools.spdx.model.package import Package
from spdx_tools.spdx.model.relationship import Relationship, RelationshipType

from mobster.cmd.generate.oci_image.constants import IS_BASE_IMAGE_ANNOTATION
from mobster.cmd.generate.oci_image.spdx_utils import find_spdx_root_packages_spdxid
from mobster.image import Image
from mobster.oci import make_oci_auth_file
from mobster.sbom.cyclonedx import get_component
from mobster.sbom.cyclonedx_wrapper import CycloneDX1BomWrapper
from mobster.sbom.spdx import get_image_package
from mobster.utils import run_async_subprocess

LOGGER = logging.getLogger(__name__)


def _image_identity(image: Image) -> str:
    """Return the canonical identity of a resolved image."""
    return image.purl_str()


def _should_add_last_image_as_build_tool(
    base_image_refs: list[str | None], base_images: dict[str, Image]
) -> bool:
    """Return whether the last image package requires a BUILD_TOOL_OF relationship."""
    parent_ref = base_image_refs[-1]
    if parent_ref is None:
        # A final FROM scratch stage has no parent or DESCENDANT_OF relationship.
        # Its preceding image, is retained only as a build tool.
        return True

    parent_image = base_images.get(parent_ref)
    if parent_image is None:
        # An unresolved parent cannot safely be matched to a builder image.
        return False

    parent_identity = _image_identity(parent_image)
    for builder_ref in base_image_refs[:-1]:
        if builder_ref is None:
            # A builder FROM scratch stage has no image identity to compare.
            continue
        builder_image = base_images.get(builder_ref)
        if builder_image and _image_identity(builder_image) == parent_identity:
            # The resolved repository, digest, and architecture identify one image.
            return True
    return False


async def get_digest_for_image_ref(image_ref: str, arch: Any = None) -> str | None:
    """
    Fetches the digest of a pullspec using oras.
    Args:
        image_ref (str): The pullspec

    Returns:
        str | None: The digest if fetched correctly. None otherwise.
    """
    with make_oci_auth_file(image_ref) as auth_file:
        cmd = [
            "oras",
            "resolve",
            "--registry-config",
            str(auth_file),
            f"{image_ref}",
        ]
        if arch:
            cmd.extend(["--platform", f"linux/{arch}"])
        code, stdout, stderr = await run_async_subprocess(cmd)
        if (not code) and stdout:
            return stdout.decode().strip()
        LOGGER.warning(
            "Problem getting digest of a base image '%s' by oras. "
            "Got digest: '%s' and STDERR: %s",
            image_ref,
            stdout.decode(),
            stderr.decode(),
        )
        return None


async def get_base_images_refs_from_dockerfile(
    parsed_dockerfile: dict[str, Any], target_stage: str | None = None
) -> list[str | None]:
    """
    Reads the base images from provided parsed dockerfile, does not include
    stages after the target of the build. So the last image returned is
    the parent image used.

    Deprecated: use --metadata-path with buildprobe output instead.

    Args:
        parsed_dockerfile (dict[str, Any]): Contents of the parsed dockerfile
        target_stage (str): The target stage for the build
    Returns:
        list[str | None]: List of base images used during build as extracted
                          from the dockerfile in the order they were used.
                          `FROM SCRATCH` is identified as `None`.

    Example:
    If the Dockerfile looks like
    FROM registry.access.redhat.com/ubi8/ubi:latest as builder
    ...
    FROM builder
    ...

    Then the relevant part of parsed_dockerfile look like
    {
        "Stages": [
            {
                "BaseName": "registry.access.redhat.com/ubi8/ubi:latest",
                "As": "builder",
                "From": {"Image": "registry.access.redhat.com/ubi8/ubi:latest"},
            },
            {
                "BaseName": "builder",
                "From": {"Stage": {"Named": "builder", "Index": 0}},
            },
        ]
    },
    """
    base_images_pullspecs: list[str | None] = []
    for stage in parsed_dockerfile.get("Stages", []):
        is_actually_image = True

        from_field = stage.get("From", {})
        # Ignore scratch image as well as
        # references to previous stages
        if "Stage" in from_field:
            is_actually_image = False
        if from_field.get("Scratch"):
            # It is an empty image
            base_images_pullspecs.append(None)
            is_actually_image = False
        base_name: str = stage.get("BaseName")
        if is_actually_image and base_name and not base_name.startswith("oci-archive:"):
            # flatpak archives are not real base images. So we skip them
            base_images_pullspecs.append(base_name.strip("'\""))

        # Don't include images after the target used for build
        alias = stage.get("As")
        if target_stage and alias and alias == target_stage:
            # The `AS` keyword of this stage matches the target
            break
        if target_stage and not alias and base_name == target_stage:
            # This stage does not use the `AS` keyword,
            # the pull-spec matches the target
            break
    return base_images_pullspecs


def get_base_images_digests_lines(base_images_digests: Path) -> list[str]:
    """
    Return lines of the base_images_digests file.

    Deprecated: use --metadata-path with buildprobe output instead.

    Args:
        base_images_digests: File containing the digests of images.
            expects the format <image_ref> <name>:<tag>@sha256:<digest>

    Returns
        List of file lines.
    """
    with open(base_images_digests, encoding="utf-8") as input_file_stream:
        return list(input_file_stream)


async def get_image_objects_from_file(base_images_digests: Path) -> dict[str, Image]:
    """
    Parses the base image digest file into a dictionary of
    image references present in a Dockerfile and Image
    objects.

    Deprecated: use --metadata-path with buildprobe output instead.

    Args:
        base_images_digests (Path): File containing the digests of images.
            expects the format <image_ref> <name>:<tag>@sha256:<digest>

    Returns:
        dict[str, Image]: Mapping of the references to Image objects
    """
    base_images_mapping = {}
    for line in get_base_images_digests_lines(base_images_digests):
        line = line.strip()
        image_ref, image_full_reference = re.split(r"\s+", line)
        image_obj = Image.from_oci_artifact_reference(image_full_reference.strip("'\""))
        base_images_mapping[image_ref.strip("'\"")] = image_obj
    return base_images_mapping


async def get_objects_for_base_images(
    base_images_refs: list[str | None],
) -> dict[str, Image]:
    """
    Gets the digests for pullspecs of the base images.
    Args:
        base_images_refs (str): The pullspecs from the parsed Dockerfile

    Returns:
        dict[str, Image]: Mapping of pullspecs and their image objects
    """
    image_objects = {}
    for image_ref in base_images_refs:
        if not image_ref:
            # Skips the "scratch" image
            continue
        if image_ref in image_objects:
            # Already resolved ref
            continue
        digest = await get_digest_for_image_ref(image_ref)
        if digest:
            image_objects[image_ref] = Image.from_image_index_url_and_digest(
                image_ref, digest
            )
    return image_objects


async def _get_images_and_their_annotations(
    base_images_refs: list[str | None], base_images: dict[str, Image]
) -> list[tuple[Image, list[dict[str, str]]]]:
    """
    Gets Image objects and their annotation dictionaries. The last
    image is the parent image.

    Args:
        base_images_refs (list[str | None]): List of image references in the order
            from the Dockerfile. One image can be used multiple times, but
            the parent image reference is the last reference in this list.
        base_images:
            Dictionary which maps each image reference to an initialized
            Image object. This mapping is not expected to be sorted.
    Returns:
        list[tuple[Image, list[dict[str, str]]]]: List of tuples, each
        contains the corresponding Image object and the annotations
        that should be applied to it. If it was used multiple times,
        multiple annotations will be present.
    """
    tuples_of_images_and_annotations: list[tuple[Image, list[dict[str, str]]]] = []
    images_and_annotations_by_identity: dict[
        str, tuple[Image, list[dict[str, str]]]
    ] = {}
    last_ans_ref = None
    for index, image_ref in enumerate(base_images_refs):
        if not image_ref:
            # This is a `FROM SCRATCH` image
            continue
        image_obj = base_images.get(image_ref)
        if not image_obj:
            LOGGER.warning(
                "Cannot get information about base image "
                "%s! THIS MEANS THE PRODUCED SBOM WILL BE"
                "INCOMPLETE!",
                image_ref,
            )
            continue
        if index == len(base_images_refs) - 1:
            image_annotation = IS_BASE_IMAGE_ANNOTATION
        else:
            image_annotation = {
                "name": "konflux:container:is_builder_image:for_stage",
                "value": str(index),
            }

        # If the image is used in multiple stages,
        # add another role annotation instead of another image package.
        image_identity = _image_identity(image_obj)
        image_and_annotations = images_and_annotations_by_identity.get(image_identity)
        if image_and_annotations is None:
            image_and_annotations = (image_obj, [])
            images_and_annotations_by_identity[image_identity] = image_and_annotations
            tuples_of_images_and_annotations.append(image_and_annotations)
        # Add the annotation to the image package
        # (same image can be used for multiple stages)
        image_and_annotations[1].append(image_annotation)
        last_ans_ref = image_and_annotations
    # Ensure that the parent image is the last item in the list,
    # it was last in the list `base_images_refs`, but could have
    # occurred multiple times
    if last_ans_ref:
        tuples_of_images_and_annotations.remove(last_ans_ref)
        tuples_of_images_and_annotations.append(last_ans_ref)
    return tuples_of_images_and_annotations


async def _get_cdx_components_from_base_images(
    base_images_refs: list[str | None], base_images: dict[str, Image]
) -> list[Component]:
    """
    Transforms the list of base images and their mapping to
    an Image object into a list of CDX Components.
    Args:
        base_images_refs (list[str]):
            list of image references, the last one is the parent image.
        base_images (dict[str, Image]):
            mapping of those references to Image objects.

    Returns:
        list[cyclonedx.model.component.Component]:
            List of CDX components to be added to an SBOM.
    """
    components = []
    for image_component, annotations in await _get_images_and_their_annotations(
        base_images_refs, base_images
    ):
        component = get_component(image_component)
        for annotation in annotations:
            component.properties.add(Property(**annotation))
        components.append(component)
    return components


async def _get_spdx_packages_from_base_images(
    base_images_refs: list[str | None], base_images: dict[str, Image]
) -> tuple[list[Package], list[Annotation]]:
    """
    Transforms the list of base images and their mapping to
    an Image object into a list of SPDX Packages.
    Args:
        base_images_refs (list[str | None]):
            list of image references, the last one is the parent image.
        base_images (dict[str, Image]):
            mapping of those references to Image objects.

    Returns:
        list[spdx_tools.spdx.model.Package]:
            List of SPDX packages to be added to an SBOM.
    """
    packages = []
    result_annotations = []
    for image, annotations in await _get_images_and_their_annotations(
        base_images_refs, base_images
    ):
        package = get_image_package(image, spdx_id=image.propose_spdx_id())
        for annotation in annotations:
            result_annotations.append(
                Annotation(
                    spdx_id=package.spdx_id,
                    annotation_type=AnnotationType.OTHER,
                    annotation_date=datetime.now(timezone.utc),
                    annotator=Actor(
                        actor_type=ActorType.TOOL, name="konflux:jsonencoded"
                    ),
                    annotation_comment=json.dumps(annotation, separators=(",", ":")),
                )
            )
        packages.append(package)
    return packages, result_annotations


async def _extend_spdx_with_base_images(
    sbom: Document, base_image_refs: list[str | None], base_images: dict[str, Image]
) -> None:
    """
    Extend the SPDX SBOM with the base images.
    Args:
        sbom (spdx_tools.spdx.model.Document):
            SBOM to be edited.
        base_image_refs (list[str | None]):
            list of image references, the last one is the parent image.
        base_images (dict[str, Image]):
            mapping of those references to Image objects.

    Returns:
        None: Nothing is returned, changes are performed in-place.
    """
    packages, annotations = await _get_spdx_packages_from_base_images(
        base_image_refs, base_images
    )
    if not packages:
        return
    sbom.packages.extend(packages)
    sbom.annotations.extend(annotations)
    root_spdxids = await find_spdx_root_packages_spdxid(sbom)
    last_image_is_a_build_tool = _should_add_last_image_as_build_tool(
        base_image_refs, base_images
    )
    for root_spdxid in root_spdxids:
        for package in packages[:-1]:
            # Those are builder images
            sbom.relationships.append(
                Relationship(
                    spdx_element_id=package.spdx_id,
                    relationship_type=RelationshipType.BUILD_TOOL_OF,
                    related_spdx_element_id=root_spdxid,
                )
            )
        # Check if the parent is also used as a build tool
        # (or if building from scratch, where the last package would also need
        # to be counted as a build tool)
        if last_image_is_a_build_tool:
            sbom.relationships.append(
                Relationship(
                    spdx_element_id=packages[-1].spdx_id,
                    relationship_type=RelationshipType.BUILD_TOOL_OF,
                    related_spdx_element_id=root_spdxid,
                )
            )
        # Otherwise, relate this image as a descendant of the last set package
        if base_image_refs[-1] is not None:
            sbom.relationships.append(
                Relationship(
                    spdx_element_id=root_spdxid,
                    relationship_type=RelationshipType.DESCENDANT_OF,
                    related_spdx_element_id=packages[-1].spdx_id,
                )
            )


async def _extend_cdx_with_base_images(
    sbom_wrapper: CycloneDX1BomWrapper,
    base_image_refs: list[str | None],
    base_images: dict[str, Image],
) -> None:
    """
    Extend the CDX SBOM with the base images.
    Args:
        sbom_wrapper (CycloneDX1BomWrapper):
            SBOM to be edited.
        base_image_refs (list[str]):
            list of image references, the last one is the parent image.
        base_images (dict[str, Image]):
            mapping of those references to Image objects.

    Returns:
        None: Nothing is returned, changes are performed in-place.
    """
    components = await _get_cdx_components_from_base_images(
        base_image_refs, base_images
    )
    sbom_wrapper.formulation.append(
        {"components": CycloneDX1BomWrapper.get_component_dicts(components)}
    )


async def extend_sbom_with_base_images(
    sbom: CycloneDX1BomWrapper | Document,
    base_images_refs: list[str | None],
    base_images_objects: dict[str, Image] | None = None,
) -> None:
    """
    Extend the SBOM with the base images from the provided Dockerfile
    according to the build target stage.
    Args:
        sbom (CycloneDX1BomWrapper | spdx_tools.spdx.model.Document): SBOM to be edited.
        base_images_refs (dict[str, Any]):
            The base_images (from metadata yaml) loaded into a dictionary.
        base_images_objects (dict[str, Image] | None):
            Pre-resolved map

    Returns:
        None: Nothing is returned, changes are performed in-place.
    """
    base_images = base_images_objects or await get_objects_for_base_images(
        base_images_refs
    )

    if isinstance(sbom, CycloneDX1BomWrapper):
        await _extend_cdx_with_base_images(sbom, base_images_refs, base_images)
    elif isinstance(sbom, Document):
        await _extend_spdx_with_base_images(sbom, base_images_refs, base_images)
