from mobster.cmd.generate.oci_image.metadata import ImageData

DIGEST = "sha256:012345678901234567890123456789012"


def test_imagedata_to_image_tag() -> None:
    """Test that ImageData can convert a pullspec with a tag into an Image,
    while preserving the tag."""
    image_data = ImageData(pullspec="example.com/foo:bar", digest=DIGEST)
    image = image_data.to_image()
    assert image.repository == "example.com/foo"
    assert image.tag == "bar"


def test_imagedata_to_image_digest() -> None:
    """Test that ImageData can convert a pullspec with a (redundant) digest."""
    image_data = ImageData(pullspec=f"example.com/foo@{DIGEST}", digest=DIGEST)
    image = image_data.to_image()
    assert image.repository == "example.com/foo"
    assert image.digest == DIGEST


def test_imagedata_to_image_tag_and_digest() -> None:
    """Preserve a digest-qualified pullspec while converting it to an Image."""
    pullspec = f"example.com/foo:bar@{DIGEST}"
    image_data = ImageData(pullspec=pullspec, digest=DIGEST)
    image = image_data.to_image()
    assert image.repository == "example.com/foo"
    assert image.tag == "bar"
    assert image.digest == DIGEST
    assert image_data.pullspec == pullspec


def test_imagedata_to_image_registry_port_no_tag() -> None:
    """Registry port colon must not be mistaken for a tag separator."""
    image_data = ImageData(
        pullspec=f"localhost:5000/namespace/repo@{DIGEST}", digest=DIGEST
    )
    image = image_data.to_image()
    assert image.repository == "localhost:5000/namespace/repo"
    assert image.tag is None
    assert image.digest == DIGEST


def test_imagedata_to_image_registry_port_with_tag() -> None:
    """When a registry port and tag are both present, the tag is extracted."""
    image_data = ImageData(pullspec=f"localhost:5000/repo:v1@{DIGEST}", digest=DIGEST)
    image = image_data.to_image()
    assert image.repository == "localhost:5000/repo"
    assert image.tag == "v1"
    assert image.digest == DIGEST
