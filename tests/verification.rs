use crx::{Crx, Error, Id, CHROMIUM_PUBLISHER_KEY_HASH};

const PUBLISHED: &[u8] = include_bytes!("../test/chromium/valid_publisher.crx3");
const TEST_PUBLISHER: &[u8] = include_bytes!("../test/chromium/valid_test_publisher.crx3");
const UNPUBLISHED: &[u8] = include_bytes!("../test/chromium/valid_no_publisher.crx3");

// SHA-256 of Chromium's kOjjKey. The other RSA signer appears first in the file.
const COMPONENT_KEY: [u8; 32] = [
    0xe9, 0x96, 0xdf, 0xa8, 0xee, 0xd3, 0x4b, 0xc6, 0x61, 0x4a, 0x57, 0xbb, 0x73, 0x08, 0xcd, 0x7e,
    0x51, 0x9b, 0xcc, 0x69, 0x08, 0x41, 0xe1, 0x96, 0x9f, 0x7c, 0xb1, 0x73, 0xef, 0x16, 0x80, 0x0a,
];

#[test]
fn accepts_chromium_production_publisher() {
    let package = Crx::try_from(PUBLISHED).unwrap();
    assert_eq!(package.id.to_string(), "ojjgnpkioondelmggbekfhllhdaimnho");
    package.verify_component(&COMPONENT_KEY).unwrap();
    package
        .verify_with_required_keys(&[CHROMIUM_PUBLISHER_KEY_HASH, COMPONENT_KEY])
        .unwrap();
}

#[test]
fn requires_the_production_publisher_even_when_all_signatures_are_valid() {
    for bytes in [UNPUBLISHED, TEST_PUBLISHER] {
        let package = Crx::try_from(bytes).unwrap();
        package.verify().unwrap();
        assert!(matches!(
            package.verify_with_required_keys(&[CHROMIUM_PUBLISHER_KEY_HASH]),
            Err(Error::MissingRequiredKey)
        ));
    }

    let package = Crx::try_from(UNPUBLISHED).unwrap();
    package.verify_with_required_keys(&[COMPONENT_KEY]).unwrap();
    assert!(matches!(
        package.verify_component(&COMPONENT_KEY),
        Err(Error::MissingRequiredKey)
    ));
}

#[test]
fn checks_the_entire_key_hash_beyond_the_crx_id() {
    let package = Crx::try_from(PUBLISHED).unwrap();
    let mut different_key = COMPONENT_KEY;
    different_key[31] ^= 1;
    assert!(matches!(
        package.verify_component(&different_key),
        Err(Error::MissingRequiredKey)
    ));
}

#[test]
fn a_cosigner_cannot_identify_the_component() {
    let package = Crx::try_from(PUBLISHED).unwrap();
    // The publisher is a verified signer, but its key does not define this ID.
    assert!(matches!(
        package.verify_component(&CHROMIUM_PUBLISHER_KEY_HASH),
        Err(Error::IdMismatch)
    ));
}

#[test]
fn requires_a_signature_from_the_key_identified_by_the_signed_id() {
    let mut package = Crx::try_from(PUBLISHED).unwrap();
    // Keep the other RSA signer and the publisher, both of which are valid.
    package.file_header.sha256_with_rsa.remove(1);
    assert!(matches!(package.verify(), Err(Error::IdMismatch)));
}

#[test]
fn verifies_the_signed_id_even_after_parsing() {
    let mut package = Crx::try_from(PUBLISHED).unwrap();
    package.id = Id::new([0; 16]);
    assert!(matches!(package.verify(), Err(Error::IdMismatch)));
}

#[test]
fn checks_every_signature_and_the_archive() {
    let mut package = Crx::try_from(PUBLISHED).unwrap();
    package.file_header.sha256_with_rsa[0]
        .signature
        .as_mut()
        .unwrap()[0] ^= 1;
    assert!(package.verify_component(&COMPONENT_KEY).is_err());

    let mut bytes = PUBLISHED.to_vec();
    *bytes.last_mut().unwrap() ^= 1;
    let package = Crx::try_from(bytes).unwrap();
    assert!(package.verify_component(&COMPONENT_KEY).is_err());
}

#[test]
fn rejects_out_of_bounds_header_lengths() {
    for size in [0, PUBLISHED.len() as u32, u32::MAX] {
        let mut bytes = PUBLISHED.to_vec();
        bytes[8..12].copy_from_slice(&size.to_le_bytes());
        assert!(matches!(
            Crx::try_from(bytes),
            Err(Error::InvalidFileHeaderSize)
        ));
    }
}

#[test]
fn preserves_optional_verified_contents() {
    let mut package = Crx::try_from(PUBLISHED).unwrap();
    package.file_header.verified_contents = Some(vec![1, 2, 3]);
    let parsed = Crx::try_from(package.to_crx()).unwrap();
    assert_eq!(parsed.file_header.verified_contents(), &[1, 2, 3]);
    parsed.verify_component(&COMPONENT_KEY).unwrap();
}
