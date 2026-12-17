import json
import logging
from dataclasses import dataclass, replace

import pytest
from _pytest.logging import LogCaptureFixture
from pytest_lazy_fixtures import lf
from spdx_tools.spdx.model.package import PackagePurpose
from spdx_tools.spdx.model.relationship import RelationshipType

from mobster.cmd.generate.oci_image.contextual_sbom import (
    BuilderPkgMetadata,
    BuilderPkgMetadataItem,
    Contextualizer,
    OriginMapping,
)
from mobster.cmd.generate.oci_image.contextual_sbom.constants import OriginType
from mobster.cmd.generate.oci_image.spdx_utils import DocumentIndexOCI
from mobster.sbom.spdx import SPDXId
from tests.spdx_builder import SPDXPackageBuilder, SPDXSBOMBuilder


class TestGenerateOrigins:
    """Test two SBOM lineages with and without builder metadata."""

    @dataclass
    class GenerateOriginsScenario:
        """Inputs and explicit expected origins for one origin-generation scenario."""

        parent_index: DocumentIndexOCI
        component_index: DocumentIndexOCI
        builder_metadata: BuilderPkgMetadata
        expected_origins: list[OriginMapping]

    @pytest.fixture
    def builder_and_intermediate(self) -> GenerateOriginsScenario:
        """Attribute packages to builder and intermediate origins using metadata.

        Component SBOM:
            Root DESCRIBES "SPDXRef-image-component".
            The component CONTAINS mergo, syft, stdlib, math-from-oras,
            math-from-syft, without-purl, and component-only.
            Both the oras and syft images are BUILD_TOOL_OF the component.
            math-from-oras is a DEPENDENCY_OF mergo.
            math-from-syft is a DEPENDENCY_OF syft.

        Parent SBOM:
            Is empty.

        Package matching:
            The two math packages share a PURL. Their dependents distinguish them.
            The Hermeto package without-purl has no PURL, and the PURL of the
            Hermeto package component-only has no match in the parent SBOM.

        Builder metadata:
            - mergo PURL -> oras BUILDER.
            - syft PURL -> syft BUILDER.
            - stdlib PURL -> oras INTERMEDIATE.
            - net PURL -> oras BUILDER, but net is absent from the component.
            - math PURL, dependency_of_purl=syft PURL -> syft BUILDER.
            - math PURL, dependency_of_purl=mergo PURL -> oras BUILDER.

        Expected origins:
            In metadata order, mergo comes from oras, syft from the syft image,
            stdlib from the oras intermediate stage, math-from-syft from syft,
            and math-from-oras from oras. The unmatched net entry contributes
            no origin, and neither Hermeto package receives one.
        """
        mergo, syft, stdlib = [
            SPDXPackageBuilder().name(name).version("1.0.0").purl(purl).build()
            for name, purl in [
                ("mergo", "pkg:golang/dario.cat/mergo@v1.0.1"),
                ("syft", "pkg:golang/syft@v1.0.1"),
                ("stdlib", "pkg:golang/stdlib@v1.0.0"),
            ]
        ]
        math_from_oras, math_from_syft = [
            SPDXPackageBuilder()
            .name(f"math-from-{name}")
            .version("1.0.0")
            .purl("pkg:golang/math@v1.0.0")
            .build()
            for name in ("oras", "syft")
        ]
        without_purl = (
            SPDXPackageBuilder()
            .name("without-purl")
            .version("1.0.0")
            .generated_by_hermeto_annotation()
            .build()
        )
        component_only = (
            SPDXPackageBuilder()
            .name("component-only")
            .version("1.0.0")
            .purl("pkg:pypi/component-only@1.0.0")
            .generated_by_hermeto_annotation()
            .build()
        )
        builder_image_oras, builder_image_syft = [
            SPDXPackageBuilder()
            .name(name)
            .spdx_id(f"SPDXRef-image-{name}")
            .version(f"sha256:{digest}")
            .purl(
                f"pkg:oci/{name}@sha256:{digest}?repository_url=quay.io/konflux-ci/{name}"
            )
            .primary_package_purpose(PackagePurpose.CONTAINER)
            .is_builder_image_for_stage_annotation(stage)
            .build()
            for stage, (name, digest) in enumerate([("oras", "aaaa"), ("syft", "bbbb")])
        ]
        component_image = (
            SPDXPackageBuilder()
            .name("component")
            .spdx_id("SPDXRef-image-component")
            .version("sha256:deadbeef")
            .purl(
                "pkg:oci/component@sha256:deadbeef?repository_url=quay.io/konflux-ci/component"
            )
            .primary_package_purpose(PackagePurpose.CONTAINER)
            .build()
        )
        component_doc = (
            SPDXSBOMBuilder()
            .name("component-doc")
            .root_describes([component_image])
            .contains(
                component_image,
                [
                    mergo,
                    syft,
                    stdlib,
                    math_from_oras,
                    math_from_syft,
                    without_purl,
                    component_only,
                ],
            )
            .dependency_of(math_from_oras, [mergo])
            .dependency_of(math_from_syft, [syft])
            .build_tool_of(builder_image_oras, [component_image])
            .build_tool_of(builder_image_syft, [component_image])
            .build()
        )
        parent_index = DocumentIndexOCI.empty()
        component_index = DocumentIndexOCI(component_doc)
        return self.GenerateOriginsScenario(
            parent_index=parent_index,
            component_index=component_index,
            builder_metadata=BuilderPkgMetadata(
                packages=[
                    BuilderPkgMetadataItem(
                        purl="pkg:golang/dario.cat/mergo@v1.0.1",
                        origin_type=OriginType.BUILDER,
                        pullspec="quay.io/konflux-ci/oras@sha256:aaaa",
                    ),
                    BuilderPkgMetadataItem(
                        purl="pkg:golang/syft@v1.0.1",
                        origin_type=OriginType.BUILDER,
                        pullspec="quay.io/konflux-ci/syft@sha256:bbbb",
                    ),
                    BuilderPkgMetadataItem(
                        purl="pkg:golang/stdlib@v1.0.0",
                        origin_type=OriginType.INTERMEDIATE,
                        pullspec="quay.io/konflux-ci/oras@sha256:aaaa",
                    ),
                    BuilderPkgMetadataItem(
                        purl="pkg:golang/net@v1.0.1",
                        origin_type=OriginType.BUILDER,
                        pullspec="quay.io/konflux-ci/oras@sha256:aaaa",
                    ),
                    BuilderPkgMetadataItem(
                        purl="pkg:golang/math@v1.0.0",
                        origin_type=OriginType.BUILDER,
                        pullspec="quay.io/konflux-ci/syft@sha256:bbbb",
                        dependency_of_purl="pkg:golang/syft@v1.0.1",
                    ),
                    BuilderPkgMetadataItem(
                        purl="pkg:golang/math@v1.0.0",
                        origin_type=OriginType.BUILDER,
                        pullspec="quay.io/konflux-ci/oras@sha256:aaaa",
                        dependency_of_purl="pkg:golang/dario.cat/mergo@v1.0.1",
                    ),
                ]
            ),
            expected_origins=[
                OriginMapping(
                    spdx_id="SPDXRef-Package-mergo",
                    pullspec="quay.io/konflux-ci/oras@sha256:aaaa",
                    type=OriginType.BUILDER,
                ),
                OriginMapping(
                    spdx_id="SPDXRef-Package-syft",
                    pullspec="quay.io/konflux-ci/syft@sha256:bbbb",
                    type=OriginType.BUILDER,
                ),
                OriginMapping(
                    spdx_id="SPDXRef-Package-stdlib",
                    pullspec="quay.io/konflux-ci/oras@sha256:aaaa",
                    type=OriginType.INTERMEDIATE,
                ),
                OriginMapping(
                    spdx_id="SPDXRef-Package-math-from-syft",
                    pullspec="quay.io/konflux-ci/syft@sha256:bbbb",
                    type=OriginType.BUILDER,
                ),
                OriginMapping(
                    spdx_id="SPDXRef-Package-math-from-oras",
                    pullspec="quay.io/konflux-ci/oras@sha256:aaaa",
                    type=OriginType.BUILDER,
                ),
            ],
        )

    @pytest.fixture
    def builder_without_metadata(
        self,
        builder_and_intermediate: GenerateOriginsScenario,
    ) -> GenerateOriginsScenario:
        """Require metadata to attribute builder and intermediate packages.

        Component and parent SBOMs:
            Reuse the indexes from builder_and_intermediate. The component has
            both BUILD_TOOL_OF images and the two math DEPENDENCY_OF edges.
            The parent SBOM contains only its root package.

        Builder metadata:
            Empty.

        Expected origins:
            No origins. The builder relationships alone cannot identify a
            package's source, and neither Hermeto package has an ancestor match.
        """
        return replace(
            builder_and_intermediate,
            builder_metadata=BuilderPkgMetadata(packages=[]),
            expected_origins=[],
        )

    @pytest.fixture
    def combined_builder_and_ancestor(self) -> GenerateOriginsScenario:
        """Match Hermeto and Syft component packages to ancestors and mergo to oras.

        Component SBOM:
            Root DESCRIBES "SPDXRef-image-component".
            The component is a DESCENDANT_OF parent, itself a DESCENDANT_OF
            grandparent. The oras image is a BUILD_TOOL_OF the component.
            The component CONTAINS requests, urllib3, bash, coreutils, sed,
            grep, and mergo, in that order. Hermeto generated requests and urllib3.

        Parent SBOM:
            Root DESCRIBES "SPDXRef-image-parent", a DESCENDANT_OF grandparent.
            Parent CONTAINS the counterparts of requests, bash, and sed.
            Grandparent CONTAINS the counterparts of urllib3, coreutils, and grep.

        Package matching:
            - requests and urllib3 each share a PURL with their Syft counterpart.
            - bash shares a SHA-256 checksum with its counterpart, which has no PURL.
            - coreutils shares a verification code with its counterpart. Neither has
              a checksum, and the grandparent's package has no PURL.
            - sed has no checksum or verification code in either SBOM. The PURLs
              differ only in distro (fedora vs ubuntu) and match after normalization.
            - grep has different checksums and verification codes in the two
              SBOMs. Matching falls back to their identical PURLs.

        Builder metadata:
            mergo PURL -> oras builder at sha256:aaaa (BUILDER).

        Expected origins:
            The oras BUILDER origin for mergo comes first, although mergo is the
            last content package in the component. The six ANCESTOR origins
            follow in component package order.
        """
        requests, urllib3 = [
            SPDXPackageBuilder()
            .name(name)
            .version(version)
            .purl(f"pkg:pypi/{name}@{version}")
            .generated_by_hermeto_annotation()
            .build()
            for name, version in [("requests", "2.32.3"), ("urllib3", "2.3.0")]
        ]
        parent_requests, grandparent_urllib3 = [
            SPDXPackageBuilder()
            .name(f"{name}-in-parent")
            .version(version)
            .purl(f"pkg:pypi/{name}@{version}")
            .build()
            for name, version in [("requests", "2.32.3"), ("urllib3", "2.3.0")]
        ]
        bash = (
            SPDXPackageBuilder()
            .name("bash")
            .version("5.2.26")
            .purl("pkg:rpm/bash@5.2.26")
            .sha256_checksum("a" * 64)
            .build()
        )
        parent_bash = (
            SPDXPackageBuilder()
            .name("bash-in-parent")
            .version("5.2.26")
            .sha256_checksum("a" * 64)
            .build()
        )
        coreutils = (
            SPDXPackageBuilder()
            .name("coreutils")
            .version("9.5")
            .purl("pkg:rpm/coreutils@9.5")
            .verification_code("b" * 40)
            .build()
        )
        grandparent_coreutils = (
            SPDXPackageBuilder()
            .name("coreutils-in-parent")
            .version("9.5")
            .verification_code("b" * 40)
            .build()
        )
        sed = (
            SPDXPackageBuilder()
            .name("sed")
            .version("4.9")
            .purl("pkg:rpm/sed@4.9?arch=x86_64&distro=fedora")
            .build()
        )
        parent_sed = (
            SPDXPackageBuilder()
            .name("sed-in-parent")
            .version("4.9")
            .purl("pkg:rpm/sed@4.9?arch=x86_64&distro=ubuntu")
            .build()
        )
        grep = (
            SPDXPackageBuilder()
            .name("grep")
            .version("3.11")
            .purl("pkg:rpm/grep@3.11")
            .sha256_checksum("c" * 64)
            .verification_code("d" * 40)
            .build()
        )
        grandparent_grep = (
            SPDXPackageBuilder()
            .name("grep-in-parent")
            .version("3.11")
            .purl("pkg:rpm/grep@3.11")
            .sha256_checksum("e" * 64)
            .verification_code("f" * 40)
            .build()
        )
        mergo = (
            SPDXPackageBuilder()
            .name("mergo")
            .version("1.0.0")
            .purl("pkg:golang/dario.cat/mergo@v1.0.1")
            .build()
        )
        oras = (
            SPDXPackageBuilder()
            .name("oras")
            .spdx_id("SPDXRef-image-oras")
            .version("sha256:aaaa")
            .purl("pkg:oci/oras@sha256:aaaa?repository_url=quay.io/konflux-ci/oras")
            .primary_package_purpose(PackagePurpose.CONTAINER)
            .is_builder_image_for_stage_annotation(0)
            .build()
        )
        parent_image = (
            SPDXPackageBuilder()
            .name("parent")
            .spdx_id("SPDXRef-image-parent")
            .version("sha256:cccc")
            .purl("pkg:oci/parent@sha256:cccc?repository_url=quay.io/konflux-ci/parent")
            .primary_package_purpose(PackagePurpose.CONTAINER)
            .build()
        )
        grandparent_image = (
            SPDXPackageBuilder()
            .name("grandparent")
            .spdx_id("SPDXRef-image-grandparent")
            .version("sha256:dddd")
            .purl(
                "pkg:oci/grandparent@sha256:dddd?repository_url=quay.io/konflux-ci/grandparent"
            )
            .primary_package_purpose(PackagePurpose.CONTAINER)
            .is_base_image_annotation()
            .build()
        )
        parent_doc = (
            SPDXSBOMBuilder()
            .name("parent-doc")
            .root_describes([parent_image])
            .descendant_of(parent_image, [grandparent_image])
            .contains(parent_image, [parent_requests, parent_bash, parent_sed])
            .contains(
                grandparent_image,
                [grandparent_urllib3, grandparent_coreutils, grandparent_grep],
            )
            .build()
        )
        component_image = (
            SPDXPackageBuilder()
            .name("component")
            .spdx_id("SPDXRef-image-component")
            .version("sha256:deadbeef")
            .purl(
                "pkg:oci/component@sha256:deadbeef?repository_url=quay.io/konflux-ci/component"
            )
            .primary_package_purpose(PackagePurpose.CONTAINER)
            .build()
        )
        component_parent = (
            SPDXPackageBuilder()
            .name("parent")
            .spdx_id("SPDXRef-image-parent")
            .version("sha256:cccc")
            .purl("pkg:oci/parent@sha256:cccc?repository_url=quay.io/konflux-ci/parent")
            .primary_package_purpose(PackagePurpose.CONTAINER)
            .is_base_image_annotation()
            .build()
        )
        component_grandparent = (
            SPDXPackageBuilder()
            .name("grandparent")
            .spdx_id("SPDXRef-image-grandparent")
            .version("sha256:dddd")
            .purl(
                "pkg:oci/grandparent@sha256:dddd?repository_url=quay.io/konflux-ci/grandparent"
            )
            .primary_package_purpose(PackagePurpose.CONTAINER)
            .is_ancestor_image_annotation()
            .build()
        )
        component_doc = (
            SPDXSBOMBuilder()
            .name("component-doc")
            .root_describes([component_image])
            .descendant_of(component_image, [component_parent])
            .descendant_of(component_parent, [component_grandparent])
            .contains(
                component_image, [requests, urllib3, bash, coreutils, sed, grep, mergo]
            )
            .build_tool_of(oras, [component_image])
            .build()
        )
        parent_index = DocumentIndexOCI(parent_doc)
        component_index = DocumentIndexOCI(component_doc)
        return self.GenerateOriginsScenario(
            parent_index=parent_index,
            component_index=component_index,
            builder_metadata=BuilderPkgMetadata(
                packages=[
                    BuilderPkgMetadataItem(
                        purl="pkg:golang/dario.cat/mergo@v1.0.1",
                        origin_type=OriginType.BUILDER,
                        pullspec="quay.io/konflux-ci/oras@sha256:aaaa",
                    )
                ]
            ),
            expected_origins=[
                OriginMapping(
                    spdx_id="SPDXRef-Package-mergo",
                    pullspec="quay.io/konflux-ci/oras@sha256:aaaa",
                    type=OriginType.BUILDER,
                ),
                OriginMapping(
                    spdx_id="SPDXRef-Package-requests",
                    pullspec="quay.io/konflux-ci/parent@sha256:cccc",
                    type=OriginType.ANCESTOR,
                ),
                OriginMapping(
                    spdx_id="SPDXRef-Package-urllib3",
                    pullspec="quay.io/konflux-ci/grandparent@sha256:dddd",
                    type=OriginType.ANCESTOR,
                ),
                OriginMapping(
                    spdx_id="SPDXRef-Package-bash",
                    pullspec="quay.io/konflux-ci/parent@sha256:cccc",
                    type=OriginType.ANCESTOR,
                ),
                OriginMapping(
                    spdx_id="SPDXRef-Package-coreutils",
                    pullspec="quay.io/konflux-ci/grandparent@sha256:dddd",
                    type=OriginType.ANCESTOR,
                ),
                OriginMapping(
                    spdx_id="SPDXRef-Package-sed",
                    pullspec="quay.io/konflux-ci/parent@sha256:cccc",
                    type=OriginType.ANCESTOR,
                ),
                OriginMapping(
                    spdx_id="SPDXRef-Package-grep",
                    pullspec="quay.io/konflux-ci/grandparent@sha256:dddd",
                    type=OriginType.ANCESTOR,
                ),
            ],
        )

    @pytest.fixture
    def combined_without_metadata(
        self,
        combined_builder_and_ancestor: GenerateOriginsScenario,
    ) -> GenerateOriginsScenario:
        """Keep all six ancestor origins when the builder metadata has no entries.

        Component and parent SBOMs:
            Reuse combined_builder_and_ancestor, including the oras builder and
            the Hermeto and Syft packages supplied by parent and grandparent.

        Builder metadata:
            Empty.

        Expected origins:
            requests, bash, and sed come from parent. urllib3, coreutils, and
            grep come from grandparent. mergo has no builder origin.
        """
        return replace(
            combined_builder_and_ancestor,
            builder_metadata=BuilderPkgMetadata(packages=[]),
            expected_origins=[
                OriginMapping(
                    spdx_id="SPDXRef-Package-requests",
                    pullspec="quay.io/konflux-ci/parent@sha256:cccc",
                    type=OriginType.ANCESTOR,
                ),
                OriginMapping(
                    spdx_id="SPDXRef-Package-urllib3",
                    pullspec="quay.io/konflux-ci/grandparent@sha256:dddd",
                    type=OriginType.ANCESTOR,
                ),
                OriginMapping(
                    spdx_id="SPDXRef-Package-bash",
                    pullspec="quay.io/konflux-ci/parent@sha256:cccc",
                    type=OriginType.ANCESTOR,
                ),
                OriginMapping(
                    spdx_id="SPDXRef-Package-coreutils",
                    pullspec="quay.io/konflux-ci/grandparent@sha256:dddd",
                    type=OriginType.ANCESTOR,
                ),
                OriginMapping(
                    spdx_id="SPDXRef-Package-sed",
                    pullspec="quay.io/konflux-ci/parent@sha256:cccc",
                    type=OriginType.ANCESTOR,
                ),
                OriginMapping(
                    spdx_id="SPDXRef-Package-grep",
                    pullspec="quay.io/konflux-ci/grandparent@sha256:dddd",
                    type=OriginType.ANCESTOR,
                ),
            ],
        )

    @pytest.mark.parametrize(
        "scenario",
        [
            lf("builder_and_intermediate"),
            lf("builder_without_metadata"),
            lf("combined_builder_and_ancestor"),
            lf("combined_without_metadata"),
        ],
    )
    def test_generate_origins(self, scenario: GenerateOriginsScenario) -> None:
        """Check the ordered list of package SPDX IDs and origins for each scenario."""
        contextualizer = Contextualizer(
            scenario.parent_index, scenario.builder_metadata
        )

        assert (
            contextualizer.generate_origins(scenario.component_index)
            == scenario.expected_origins
        )


@pytest.mark.skip("to be implemented")
def test_resolve_origins(
    sbom_index_two_images: DocumentIndexOCI,
    parent_index: DocumentIndexOCI,
) -> None:
    origins = [
        OriginMapping(
            spdx_id="SPDXRef-Package-mergo-from-oras",
            pullspec="quay.io/konflux-ci/oras@sha256:aaaa",
            type=OriginType.BUILDER,
        ),
        OriginMapping(
            spdx_id="SPDXRef-Package-stdlib-from-oras",
            pullspec="quay.io/konflux-ci/oras@sha256:aaaa",
            type=OriginType.INTERMEDIATE,
        ),
        OriginMapping(
            spdx_id="SPDXRef-Package-syft-from-syft",
            pullspec="quay.io/konflux-ci/syft@sha256:bbbb",
            type=OriginType.BUILDER,
        ),
        OriginMapping(
            spdx_id="SPDXRef-Package-math-from-syft",
            pullspec="quay.io/konflux-ci/syft@sha256:bbbb",
            type=OriginType.BUILDER,
        ),
        OriginMapping(
            spdx_id="SPDXRef-Package-math-from-oras",
            pullspec="quay.io/konflux-ci/oras@sha256:aaaa",
            type=OriginType.BUILDER,
        ),
    ]

    # mapping of image package spdx ids to the package spdx ids that it has a
    # CONTAINS relationship with
    expected_package_attribution = {
        "SPDXRef-image-component": {
            "SPDXRef-Package-requests",
            "SPDXRef-Package-urllib3",
            "SPDXRef-Package-without-purl",
            "SPDXRef-Package-component-only",
            "SPDXRef-Package-bash",
            "SPDXRef-Package-coreutils",
            "SPDXRef-Package-sed",
            "SPDXRef-Package-grep",
        },
        "SPDXRef-image-oras-1234-intermediate": {
            "SPDXRef-Package-stdlib-from-oras",
        },
        "SPDXRef-image-oras-1234": {
            "SPDXRef-Package-mergo-from-oras",
            "SPDXRef-Package-math-from-oras",
        },
        "SPDXRef-image-syft-1234": {
            "SPDXRef-Package-math-from-syft",
            "SPDXRef-Package-syft-from-syft",
        },
    }

    resolved = Contextualizer(
        parent_index, BuilderPkgMetadata(packages=[])
    ).resolve_origins(sbom_index_two_images, origins)

    for (
        image_spdx_id,
        expected_contains_spdx_ids,
    ) in expected_package_attribution.items():
        image_pkg = resolved.package_by_spdx_id(image_spdx_id)

        contains_spdx_ids: set[SPDXId] = {
            rel.related_spdx_element_id  # type: ignore
            for rel in image_pkg.filter_parent_relationships(RelationshipType.CONTAINS)
        }

        assert contains_spdx_ids == expected_contains_spdx_ids


def _contextualize_sbom_index() -> DocumentIndexOCI:
    """Index a component SBOM with an oras builder and two packages sharing a math PURL.

    The builder image contains both math packages. Only math-b has a
    DEPENDENCY_OF relationship, and its dependent has no PURL.
    """
    oras_img_pkg = (
        SPDXPackageBuilder()
        .name("oras")
        .version("sha256:aaaa")
        .purl("pkg:oci/oras@sha256:aaaa?repository_url=quay.io/konflux-ci/oras")
        .spdx_id("SPDXRef-image-oras-1234")
        .is_builder_image_for_stage_annotation(0)
        .build()
    )
    mergo_pkg = (
        SPDXPackageBuilder()
        .name("pkg1")
        .spdx_id("SPDXRef-Package-mergo-from-oras")
        .version("1.0.0")
        .purl("pkg:golang/dario.cat/mergo@v1.0.1")
        .build()
    )
    stdlib_pkg = (
        SPDXPackageBuilder()
        .name("pkg2")
        .spdx_id("SPDXRef-Package-stdlib-from-oras")
        .version("1.0.0")
        .purl("pkg:golang/stdlib@v1.0.0")
        .build()
    )
    math_a = (
        SPDXPackageBuilder()
        .name("same_purl_pkg_1")
        .spdx_id("SPDXRef-Package-math-a")
        .version("1.0.0")
        .purl("pkg:golang/math@v1.0.0")
        .build()
    )
    math_b = (
        SPDXPackageBuilder()
        .name("same_purl_pkg_2")
        .spdx_id("SPDXRef-Package-math-b")
        .version("1.0.0")
        .purl("pkg:golang/math@v1.0.0")
        .build()
    )
    parent_without_purl = (
        SPDXPackageBuilder()
        .name("parent_without_purl")
        .spdx_id("SPDXRef-Package-parent-no-purl")
        .version("1.0.0")
        .build()
    )
    component_image = (
        SPDXPackageBuilder()
        .name("image")
        .spdx_id("SPDXRef-image-component")
        .version("sha256:deadbeef")
        .purl("pkg:oci/image@sha256:deadbeef")
        .primary_package_purpose(PackagePurpose.CONTAINER)
        .build()
    )
    document = (
        SPDXSBOMBuilder()
        .name("testing-doc")
        .root_describes([component_image])
        .build_tool_of(oras_img_pkg, [component_image])
        .contains(
            oras_img_pkg, [mergo_pkg, stdlib_pkg, math_a, math_b, parent_without_purl]
        )
        .dependency_of(math_b, [parent_without_purl])
    ).build()

    return DocumentIndexOCI(document)


def _contextualize_metadata() -> BuilderPkgMetadata:
    return BuilderPkgMetadata(
        packages=[
            BuilderPkgMetadataItem(
                purl="pkg:golang/dario.cat/mergo@v1.0.1",
                origin_type=OriginType.BUILDER,
                pullspec="quay.io/konflux-ci/oras@sha256:aaaa",
            ),
            BuilderPkgMetadataItem(
                purl="pkg:golang/stdlib@v1.0.0",
                origin_type=OriginType.INTERMEDIATE,
                pullspec="quay.io/konflux-ci/oras@sha256:aaaa",
            ),
            BuilderPkgMetadataItem(
                purl="pkg:golang/net@v1.0.1",
                origin_type=OriginType.BUILDER,
                pullspec="quay.io/konflux-ci/oras@sha256:aaaa",
            ),
            BuilderPkgMetadataItem(
                purl="pkg:golang/math@v1.0.0",
                origin_type=OriginType.BUILDER,
                pullspec="quay.io/konflux-ci/oras@sha256:aaaa",
            ),
            BuilderPkgMetadataItem(
                purl="pkg:golang/math@v1.0.0",
                origin_type=OriginType.BUILDER,
                pullspec="quay.io/konflux-ci/oras@sha256:aaaa",
                dependency_of_purl="pkg:golang/parent-expected@v1.0.0",
            ),
        ]
    )


@pytest.mark.skip
def test_contextualize(
    caplog: LogCaptureFixture,
    parent_index: DocumentIndexOCI,
) -> None:
    index = _contextualize_sbom_index()
    metadata = _contextualize_metadata()
    contextualizer = Contextualizer(parent_index, metadata)

    with caplog.at_level(logging.INFO):
        document = contextualizer.contextualize(index)

    assert document is index.doc
    assert contextualizer.stats.total_metadata == len(metadata.packages)
    assert contextualizer.stats.purl_mismatch == 1
    assert contextualizer.stats.ambiguous_purls == 1
    assert contextualizer.stats.faulty_dependency_of == 1
    assert contextualizer.stats.package_is_not_dependency == 1
    assert contextualizer.stats.dependent_has_no_purl == 1

    builder_log_messages = [
        record.message
        for record in caplog.records
        if record.name == "mobster.cmd.generate.oci_image.contextual_sbom"
    ]
    assert (
        "PURLs in generated SBOM do not match PURL from metadata: pkg:golang/net@v1.0.1"
    ) in builder_log_messages
    assert (
        "Ambiguous PURL 'pkg:golang/math@v1.0.0' describes multiple packages "
        "and does not have DEPENDENCY_OF relationship!"
    ) in builder_log_messages
    assert (
        "Parent package with ID 'SPDXRef-Package-parent-no-purl' has no PURL"
    ) in builder_log_messages
    assert (
        "Ambiguous PURL 'pkg:golang/math@v1.0.0' describes multiple "
        "packages and DEPENDENCY_OF relationship "
        "(pkg:golang/parent-expected@v1.0.0) could not be resolved!"
    ) in builder_log_messages
    assert (
        "Package 'SPDXRef-Package-math-a' has no relationships"
        " where it is dependency of anything!"
    ) in builder_log_messages

    summary_records = [
        record
        for record in caplog.records
        if record.name == "mobster.cmd.generate.oci_image.contextual_sbom.logging"
    ]
    assert len(summary_records) == 1

    log_data = json.loads(summary_records[0].message)
    per_builder_by_id = {
        entry["builder_spdx_id"]: entry for entry in log_data["per_builder_stats"]
    }

    assert log_data["event_type"] == "contextual_sbom_builder_statistics"
    assert log_data["component_packages"] == {
        "total": len(metadata.packages),
        "purl_mismatch": 1,
        "ambiguous_purls": 1,
        "faulty_dependency_of": 1,
        "package_is_not_dependency": 1,
        "dependent_has_no_purl": 1,
    }
    assert per_builder_by_id == {
        "SPDXRef-image-oras-1234": {
            "builder_spdx_id": "SPDXRef-image-oras-1234",
            "builder_purl": (
                "pkg:oci/oras@sha256:aaaa?repository_url=quay.io/konflux-ci/oras"
            ),
            "origins": {"builder": 1, "intermediate": 0, "external": 0},
        },
        "SPDXRef-image-oras-1234-intermediate": {
            "builder_spdx_id": "SPDXRef-image-oras-1234-intermediate",
            "builder_purl": "",
            "origins": {"builder": 0, "intermediate": 1, "external": 0},
        },
    }
