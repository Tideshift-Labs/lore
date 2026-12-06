// SPDX-FileCopyrightText: 2026 Tideshift Labs
// SPDX-License-Identifier: MIT
//! Fragment object metadata on `lore-aws`'s own `ObjectMetadata` type.
//!
//! The encoding stays in `lore-aws` (`lore_aws::store::object_metadata`), the same one
//! [`crate::s3_sdk::object_metadata`] delegates to. So objects either client wrote read the same.
//! This module adds only the two conversions the governed transport needs: the fragment-provider
//! seam carries metadata as `(String, String)` pairs.
use lore_aws::aws::item::ByteStr;
use lore_aws::aws::s3::ObjectMetadata;
pub use lore_aws::store::object_metadata::ObjectMetadataError;
pub use lore_aws::store::object_metadata::PAYLOAD_FLAGS;
use lore_base::types::Fragment;

/// The object metadata that carries `fragment`.
pub fn to_object_metadata(fragment: &Fragment) -> ObjectMetadata {
    lore_aws::store::object_metadata::to_object_metadata(fragment)
}

/// Recover the fragment from an object's metadata. No metadata at all is
/// [`ObjectMetadataError::Absent`], as on the SDK path.
pub fn from_object_metadata(
    metadata: Option<&ObjectMetadata>,
) -> Result<Fragment, ObjectMetadataError> {
    match metadata {
        Some(metadata) => lore_aws::store::object_metadata::from_object_metadata(metadata),
        None => Err(ObjectMetadataError::Absent),
    }
}

/// Metadata as the fragment-provider seam carries it, in the order it was stored.
pub fn to_pairs(metadata: &ObjectMetadata) -> Vec<(String, String)> {
    metadata
        .iter()
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .collect()
}

/// Metadata from the fragment-provider seam's pairs. A repeated name keeps its last value, which is
/// what S3 stores for a repeated header.
pub fn from_pairs(pairs: &[(String, String)]) -> ObjectMetadata {
    let mut metadata = ObjectMetadata::new();
    for (name, value) in pairs {
        metadata.insert(ByteStr::copy_from_str(name), ByteStr::copy_from_str(value));
    }
    metadata
}

#[cfg(test)]
mod tests {
    use lore_base::types::FragmentFlags;

    use super::*;

    /// The key and value format `lore-aws` writes. Pinned because objects already in deployed
    /// buckets carry exactly this, whichever client reads them.
    const KEY: &str = "lore-fragment";

    fn fragment() -> Fragment {
        Fragment {
            flags: FragmentFlags::PayloadCompressedZstd.bits(),
            size_payload: 4096,
            size_content: 16384,
        }
    }

    #[test]
    fn writes_the_single_key_the_stored_objects_carry() {
        let pairs = to_pairs(&to_object_metadata(&fragment()));

        assert_eq!(pairs, vec![(KEY.to_owned(), "8:4096:16384".to_owned())]);
    }

    #[test]
    fn round_trips_a_fragment() {
        let encoded = to_object_metadata(&fragment());

        assert_eq!(from_object_metadata(Some(&encoded)), Ok(fragment()));
    }

    #[test]
    fn reads_an_object_stored_in_the_pinned_format() {
        let stored = from_pairs(&[(KEY.to_owned(), "8:4096:16384".to_owned())]);

        assert_eq!(from_object_metadata(Some(&stored)), Ok(fragment()));
    }

    #[test]
    fn drops_flags_that_do_not_describe_the_payload() {
        let mut tainted = fragment();
        tainted.flags |= FragmentFlags::PayloadStoredDurable.bits();

        assert_eq!(
            from_object_metadata(Some(&to_object_metadata(&tainted))),
            Ok(fragment())
        );
    }

    #[test]
    fn reports_missing_metadata_as_absent() {
        assert_eq!(from_object_metadata(None), Err(ObjectMetadataError::Absent));
        assert_eq!(
            from_object_metadata(Some(&ObjectMetadata::new())),
            Err(ObjectMetadataError::Absent)
        );
        let unrelated = from_pairs(&[("unrelated".to_owned(), "8:1:1".to_owned())]);
        assert_eq!(
            from_object_metadata(Some(&unrelated)),
            Err(ObjectMetadataError::Absent)
        );
    }

    #[test]
    fn reports_a_damaged_value_as_malformed_not_absent() {
        let stored = from_pairs(&[(KEY.to_owned(), "8:nope:1".to_owned())]);

        assert!(matches!(
            from_object_metadata(Some(&stored)),
            Err(ObjectMetadataError::Malformed(_))
        ));
    }

    #[test]
    fn pairs_round_trip_in_order() {
        let pairs = vec![
            ("b".to_owned(), "2".to_owned()),
            ("a".to_owned(), "1".to_owned()),
        ];

        assert_eq!(to_pairs(&from_pairs(&pairs)), pairs);
    }

    #[test]
    fn a_repeated_pair_name_keeps_its_last_value() {
        let metadata = from_pairs(&[
            ("a".to_owned(), "1".to_owned()),
            ("a".to_owned(), "2".to_owned()),
        ]);

        assert_eq!(to_pairs(&metadata), vec![("a".to_owned(), "2".to_owned())]);
    }
}
