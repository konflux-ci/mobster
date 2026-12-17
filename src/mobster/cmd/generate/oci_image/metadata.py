"""Pydantic classes for parsing SBOM metadata files."""

from pydantic import BaseModel, Field

from mobster.image import DIGEST_PATTERN, PULLSPEC_DIGEST_PATTERN, Image


class ImageData(BaseModel):
    """Image information provided by each entry of SBOMMetadata."""

    pullspec: str = Field(pattern=PULLSPEC_DIGEST_PATTERN)
    digest: str = Field(pattern=DIGEST_PATTERN)

    def to_image(self, arch: str | None = None) -> Image:
        """Convert to a Mobster image."""
        pullspec_without_digest = str(self.pullspec).split("@", 1)[0]

        # If the pullspec has a tag, use the helper to split repository and tag.
        # Check only the last path segment for a colon to avoid matching
        # port separators in the registry (e.g. localhost:5000/repo).
        if ":" in pullspec_without_digest.rsplit("/", 1)[-1]:
            return Image.from_image_index_url_and_digest(
                pullspec_without_digest, self.digest, arch
            )

        # Otherwise, initialize the image directly.
        return Image(pullspec_without_digest, self.digest, arch=arch)


class SBOMMetadata(BaseModel):
    """Dataclass describing an OCI image and its dependency images."""

    # parent (base) image of the final stage (FROM in the last stage)
    base_image: ImageData | None = None
    # base images of builder stages (non-final FROM stages)
    builder_base_images: list[ImageData] = []
    # any extra images to be included in the SBOM
    # such as "external" images (COPY --from=image)
    extra_images: list[ImageData] = []
