"""
Functions and types for builder content contextualization.
"""

import re
from dataclasses import dataclass
from logging import getLogger

import pydantic as pdc
from spdx_tools.spdx.model.document import Document
from spdx_tools.spdx.model.relationship import Relationship, RelationshipType

from mobster.cmd.generate.oci_image.contextual_sbom.constants import OriginType
from mobster.cmd.generate.oci_image.contextual_sbom.logging import (
    BuilderStatistics,
    PerBuilderStats,
)
from mobster.cmd.generate.oci_image.contextual_sbom.match_utils import (
    validate_and_compare_purls,
)
from mobster.cmd.generate.oci_image.spdx_utils import DocumentIndexOCI, PackageContext
from mobster.error import BuilderContextualizationError
from mobster.purl import PURL
from mobster.sbom.spdx import SPDXId, get_package_purl

LOGGER = getLogger(__name__)


class MissingImagePackageForPullspec(BuilderContextualizationError):
    """
    Raised when an image package could not be found based on a pullspec.
    """


class MissingImageContainsPackage(BuilderContextualizationError):
    """
    Raised when a CONTAINS relationship between an image package and a package
    is not found in the SBOM.
    """


class BuilderPkgMetadataItem(pdc.BaseModel):
    """
    Pydantic model representing origin information about a package from Capo.

    Attributes:
        purl: string representation of a PackageURL for the scanned package
        checksums: list of sha256 checksums for the package in string
            representation with algorithm prepended (sha256:...)
        dependency_of_purl: PURL of the package that this package is a DEPENDENCY_OF
        origin_type: "builder", "intermediate" (or "external" - unused)
            based on the origin of the package
        pullspec: pullspec of the image this package originates from
    """

    purl: str
    checksums: list[str] = pdc.Field(default_factory=list)
    dependency_of_purl: str | None = pdc.Field(default=None)
    origin_type: OriginType
    pullspec: str

    @pdc.field_validator("checksums", mode="after")
    @classmethod
    def validate_checksums(cls, value: list[str]) -> list[str]:
        """
        Validate that each checksum is a valid SHA256 hexdigest with sha256: prefix.

        Args:
            value: List of checksum strings to validate

        Returns:
            List of validated and normalized checksum strings (lowercase)

        Raises:
            ValueError: If any checksum is not a valid SHA256 hexdigest format
        """
        validated_checksums = []
        for checksum in value:
            if not re.match(r"^sha256:[0-9a-f]{64}$", checksum, re.IGNORECASE):
                raise ValueError(
                    f"Invalid checksum format: {checksum}. "
                    "Expected format: sha256:<64-character-hexadecimal-string>"
                )
            validated_checksums.append(checksum.lower())
        return validated_checksums


class BuilderPkgMetadata(pdc.BaseModel):
    """
    Pydantic model representing origin information of all packages from Capo.

    Attributes:
        packages: list of package origin models from a build
    """

    packages: list[BuilderPkgMetadataItem]


@dataclass
class OriginMapping:
    """
    Associate a component package with the image it originates from.

    Attributes:
        spdx_id: SPDX ID of the package in the component SBOM
        pullspec: Pullspec of the image the package originates from
        type: How the source image relates to the component image
    """

    spdx_id: SPDXId
    pullspec: str
    type: OriginType


class Contextualizer:
    """
    Class for contextualization handling.

    Its contextualize methods automatically populate statistics.
    """

    def __init__(
        self,
        parent_index: DocumentIndexOCI,
        builder_metadata: BuilderPkgMetadata,
    ) -> None:
        """Initialize contextualization inputs.

        Args:
            parent_index: indexed parent SBOM
            builder_metadata: parsed builder package metadata from Capo
        """
        self.parent_index = parent_index
        self.builder_metadata = builder_metadata
        self.stats = BuilderStatistics()

    def contextualize(self, component_index: DocumentIndexOCI) -> Document:
        """
        Run the whole contextualization chain, log statistics.

        Args:
            component_index: indexed input SBOM document
        Returns:
            Contextualized SBOM document
        Raises:
            ContextualWorkflowError: in case of a problem
        """
        origins = self.generate_origins(component_index)
        new_index = self.resolve_origins(component_index, origins)
        self.stats.log_summary_structured()
        return new_index.doc

    def generate_origins(
        self, component_index: DocumentIndexOCI
    ) -> list[OriginMapping]:
        """
        Identify package origins using builder metadata and the parent SBOM.

        Args:
            component_index: indexed SPDX document to source packages from

        Returns:
            Mappings associating component packages with their source images
            and origin types. Builder metadata mappings precede ancestor mappings.
        """
        builder_origins = self._generate_builder_origins(component_index)
        return builder_origins + self._generate_ancestor_origins(component_index)

    def _generate_ancestor_origins(
        self, component_index: DocumentIndexOCI
    ) -> list[OriginMapping]:
        """
        Identify ancestor image origins by matching packages in the parent SBOM.

        Args:
            component_index: indexed SPDX document to source packages from

        Returns:
            Mappings associating matched component packages with the ancestor
            images attributed to them in the parent SBOM.
        """
        origins: list[OriginMapping] = []

        for component_pkg_ctx in component_index.content_packages:
            if component_pkg_ctx.generated_by_hermeto:
                # use Hermeto-Syft matching logic
                origin = self._generate_hermeto_syft_origin(component_pkg_ctx)
                if origin is not None:
                    origins.append(origin)
            else:
                # Use Syft-Syft matching logic
                # first checksums, then package verification codes, then PURLs
                origin = self._generate_syft_syft_origin(component_pkg_ctx)
                if origin is not None:
                    origins.append(origin)
                # if origin is None, it is likely a component-only package,
                # nothing to do here

        return origins

    def _resolve_package_matches(
        self,
        component_pkg_ctx: PackageContext,
        ancestor_matches: list[PackageContext],
    ) -> OriginMapping | None:
        """
        Look up the image attributed to a matching package in the parent SBOM.

        Returns:
            A mapping associating the component package with the matched
            package's ancestor image, or None if there are no matches.

        Raises:
            NotImplementedError: when more than one ancestor package matches.
            MissingImageContainsPackage: when no image package was found in the
                parent SBOM that CONTAINS the matched parent package.
        """
        if not ancestor_matches:
            return None

        if len(ancestor_matches) > 1:
            raise NotImplementedError("no dep resolution yet")

        origin_pullspec = self.parent_index.get_image_attribution_pullspec(
            ancestor_matches[0].pkg.spdx_id
        )
        if origin_pullspec is None:
            raise MissingImageContainsPackage(
                "Could not find image package CONTAINS "
                f"relationship to package {ancestor_matches[0].pkg.spdx_id}."
            )

        return OriginMapping(
            spdx_id=component_pkg_ctx.pkg.spdx_id,
            pullspec=origin_pullspec,
            type=OriginType.ANCESTOR,
        )

    def _generate_hermeto_syft_origin(
        self, component_pkg_ctx: PackageContext
    ) -> OriginMapping | None:
        """
        Identify a Hermeto package's ancestor image by matching its normalized
        PURL against packages in the parent SBOM.

        Returns:
            A mapping associating the component package with its ancestor image,
            or None if the package has no PURL or no matching ancestor package.
        """
        # can't do hermeto matching without a PURL
        if component_pkg_ctx.purl is None:
            return None

        parent_pkgs_by_purl = self.parent_index.packages_by_purl(component_pkg_ctx.purl)
        return self._resolve_package_matches(component_pkg_ctx, parent_pkgs_by_purl)

    def _generate_syft_syft_origin(
        self, component_pkg_ctx: PackageContext
    ) -> OriginMapping | None:
        """
        Identify a Syft package's ancestor image by matching packages in the
        parent SBOM by checksum, verification code, then PURL.

        Returns:
            A mapping associating the component package with its ancestor image,
            or None if no ancestor package matches.
        """
        parent_pkgs_by_checksum = self.parent_index.packages_by_checksum_id(
            component_pkg_ctx.checksum_identity
        )
        origin = self._resolve_package_matches(
            component_pkg_ctx, parent_pkgs_by_checksum
        )
        if origin is not None:
            return origin

        verification_code = component_pkg_ctx.pkg.verification_code
        if verification_code is not None and verification_code.value:
            parent_pkgs_by_verification_code = (
                self.parent_index.packages_by_verification_code(verification_code.value)
            )
            origin = self._resolve_package_matches(
                component_pkg_ctx, parent_pkgs_by_verification_code
            )
            if origin is not None:
                return origin

        if component_pkg_ctx.purl is not None:
            parent_pkgs_by_purl = self.parent_index.packages_by_purl(
                component_pkg_ctx.purl
            )
            return self._resolve_package_matches(component_pkg_ctx, parent_pkgs_by_purl)

        return None

    def _generate_builder_origins(
        self, component_index: DocumentIndexOCI
    ) -> list[OriginMapping]:
        """
        Identify package origins recorded in builder metadata.

        Args:
            component_index: indexed SPDX document to source packages from

        Returns:
            Mappings associating matched component packages with the source
            images and origin types recorded in the metadata.
        """

        origins = []

        self.stats.total_metadata = len(self.builder_metadata.packages)

        for pkg_meta in self.builder_metadata.packages:
            packages_by_purl = component_index.packages_by_purl(PURL(pkg_meta.purl))
            # The following condition would imply that the syft scan during the
            # build and the syft scan in Capo don't generate all identical PURLs.
            # This is unlikely to happen, but it makes sense to try to contextualize
            # other packages where this mismatch doesn't exist.
            if len(packages_by_purl) == 0:
                LOGGER.warning(
                    "PURLs in generated SBOM do not match PURL from metadata: %s",
                    pkg_meta.purl,
                )
                self.stats.purl_mismatch += 1
                continue

            pkg_to_contextualize = None
            if len(packages_by_purl) == 1:
                pkg_to_contextualize = packages_by_purl[0]
            else:
                if pkg_meta.dependency_of_purl is None:
                    LOGGER.info(
                        "Ambiguous PURL '%s' describes multiple packages "
                        "and does not have DEPENDENCY_OF relationship!",
                        pkg_meta.purl,
                    )
                    self.stats.ambiguous_purls += 1
                    # can't resolve ambiguous PURL, this package should not be
                    # contextualized
                    continue

                pkg_to_contextualize = self._resolve_dependency_of(
                    packages_by_purl,
                    component_index,
                    pkg_meta.dependency_of_purl,
                )
                if pkg_to_contextualize is None:
                    LOGGER.info(
                        "Ambiguous PURL '%s' describes multiple packages "
                        "and DEPENDENCY_OF relationship (%s) could not be resolved!",
                        pkg_meta.purl,
                        pkg_meta.dependency_of_purl,
                    )
                    self.stats.faulty_dependency_of += 1
                    # can't resolve ambiguous PURL, this package should not be
                    # contextualized
                    continue

            origins.append(
                OriginMapping(
                    spdx_id=pkg_to_contextualize.pkg.spdx_id,
                    pullspec=pkg_meta.pullspec,
                    type=pkg_meta.origin_type,
                )
            )
        return origins

    def _resolve_dependency_of(
        self,
        packages: list[PackageContext],
        index: DocumentIndexOCI,
        dependency_of_purl: str,
    ) -> PackageContext | None:
        """
        From candidate packages, try to find the package that has a DEPENDENCY_OF
        relationship to a package that has the passed dependency_of_purl.

        When multiple packages have the same PURL, we don't know how to
        contextualize them, since Capo only tracks package origins by PURLs. These
        packages can differ by which packages they are a dependency of, so we can
        use the origin of those parent packages to also resolve the dependent
        packages.

        Args:
            packages: List of package contexts to search through
            index: Document index containing SPDX packages and relationships
            dependency_of_purl: PURL string of the package that the target package
                is a dependency of

        Returns:
            PackageContext matching the criteria, or None if package could not be
            determined.
        """
        for pkg_context in packages:
            rels = pkg_context.filter_parent_relationships(
                RelationshipType.DEPENDENCY_OF
            )
            if len(rels) == 0:
                LOGGER.warning(
                    "Package '%s' has no relationships"
                    " where it is dependency of anything!",
                    pkg_context.pkg.spdx_id,
                )
                self.stats.package_is_not_dependency += 1
                continue

            dependency_of_spdx_id = rels[0].related_spdx_element_id
            if not isinstance(dependency_of_spdx_id, str):
                raise BuilderContextualizationError(
                    "DEPENDENCY_OF relationship has empty related_spdx_element_id"
                )

            parent_pkg_context = index.try_package_by_spdx_id(dependency_of_spdx_id)
            if parent_pkg_context is None:
                raise BuilderContextualizationError(
                    f"Invalid SBOM; Package with id {dependency_of_spdx_id} "
                    "from relationship is not present."
                )

            parent_purl = get_package_purl(parent_pkg_context.pkg)
            if not parent_purl:
                LOGGER.info(
                    "Parent package with ID '%s' has no PURL", dependency_of_spdx_id
                )
                self.stats.dependent_has_no_purl += 1
                continue

            if validate_and_compare_purls(parent_purl, dependency_of_purl):
                return pkg_context

        return None

    def resolve_origins(
        self, index: DocumentIndexOCI, origins: list[OriginMapping]
    ) -> DocumentIndexOCI:
        """
        Update image CONTAINS relationships to reflect the supplied package origins.

        Args:
            index: object indexing the underlying SPDX document
            origins: mappings identifying each package's source image and origin type

        Returns:
            The index with updated image-to-package relationships.
        """

        for origin in origins:
            current_relationship = self._find_current_image_contains_relationship(
                index,
                origin.spdx_id,
            )
            if current_relationship is None:
                raise MissingImageContainsPackage(
                    "Could not find image package CONTAINS "
                    f"relationship to package {origin.spdx_id}."
                )

            matched_img_pkg_ctx = index.image_package_by_pullspec(origin.pullspec)
            if matched_img_pkg_ctx is None:
                raise MissingImagePackageForPullspec(
                    f"Could not find image package for pullspec: {origin.pullspec}"
                )
            new_parent_spdx_id = matched_img_pkg_ctx.pkg.spdx_id
            new_parent_purl = get_package_purl(matched_img_pkg_ctx.pkg)

            if origin.type == OriginType.INTERMEDIATE:
                # This is the only differing branch of code,
                # external and builder origins should behave the same
                # at this point
                int_img_pkg_ctx = index.ensure_intermediate_image_package(
                    matched_img_pkg_ctx
                )
                new_parent_spdx_id = int_img_pkg_ctx.pkg.spdx_id
                new_parent_purl = get_package_purl(int_img_pkg_ctx.pkg)

            # It is for logging purposes only, no need to interrupt the run
            # if purl is missing
            new_parent_purl = new_parent_purl or ""

            builder_stats = self.stats.per_builder_stats.setdefault(
                new_parent_spdx_id,
                PerBuilderStats(
                    builder_spdx_id=new_parent_spdx_id, builder_purl=new_parent_purl
                ),
            )
            builder_stats.origin_types[origin.type] += 1
            index.reparent_relationship(current_relationship, new_parent_spdx_id)

        return index

    @staticmethod
    def _find_current_image_contains_relationship(
        index: DocumentIndexOCI, pkg_spdx_id: SPDXId
    ) -> Relationship | None:
        """
        Find the current relationship where an image package CONTAINS the package
        with the passed spdx_id.

        Args:
            index: Document index containing SPDX packages and relationships
            pkg_spdx_id: SPDX ID of the package to find CONTAINS relationship for

        Returns:
            Relationship where an image package CONTAINS the specified package,
            or None if no such relationship exists.
        """
        current_relationship = None

        for img_pkg_ctx in index.image_packages():
            rels = [
                rel
                for rel in img_pkg_ctx.filter_parent_relationships(
                    RelationshipType.CONTAINS
                )
                if rel.related_spdx_element_id == pkg_spdx_id
            ]
            if len(rels) == 0:
                continue

            current_relationship = rels[0]

        return current_relationship
