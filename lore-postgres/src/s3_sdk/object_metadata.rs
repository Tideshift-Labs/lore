// SPDX-FileCopyrightText: 2026 Tideshift Labs
// SPDX-License-Identifier: MIT
//! `lore-aws`'s fragment object metadata, in the AWS SDK's `HashMap<String, String>` form.
//!
//! Upstream v0.15.0 moved `lore-aws`'s `to_object_metadata`/`from_object_metadata` onto its own
//! client's `ObjectMetadata` type. This crate still talks to S3 through the AWS SDK (see
//! [`super`]), whose currency is a `HashMap`. So these two functions keep the old signatures and
//! convert, and the encoding itself stays in `lore-aws`: one format, one implementation, for
//! objects either client wrote.
use std::collections::HashMap;

use lore_aws::aws::item::ByteStr;
use lore_aws::aws::s3::ObjectMetadata;
pub use lore_aws::store::object_metadata::ObjectMetadataError;
pub use lore_aws::store::object_metadata::PAYLOAD_FLAGS;
use lore_base::types::Fragment;

/// The object metadata that carries `fragment`, as the SDK's `PutObject` takes it.
pub fn to_object_metadata(fragment: &Fragment) -> HashMap<String, String> {
    lore_aws::store::object_metadata::to_object_metadata(fragment)
        .iter()
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .collect()
}

/// Recover the fragment from the object metadata the SDK returned on a `GetObject` or
/// `HeadObject`. No metadata at all is [`ObjectMetadataError::Absent`], as before.
pub fn from_object_metadata(
    metadata: Option<&HashMap<String, String>>,
) -> Result<Fragment, ObjectMetadataError> {
    let Some(metadata) = metadata else {
        return Err(ObjectMetadataError::Absent);
    };

    let mut converted = ObjectMetadata::new();
    for (name, value) in metadata {
        converted.insert(ByteStr::copy_from_str(name), ByteStr::copy_from_str(value));
    }

    lore_aws::store::object_metadata::from_object_metadata(&converted)
}

#[cfg(test)]
mod tests {
    use lore_base::types::FragmentFlags;

    use super::*;

    /// The key and value format `lore-aws` writes. Pinned here because objects already in
    /// deployed buckets carry exactly this, whichever client reads them.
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
        let encoded = to_object_metadata(&fragment());

        assert_eq!(encoded.len(), 1, "one key, not one per field");
        assert_eq!(encoded.get(KEY).map(String::as_str), Some("8:4096:16384"));
    }

    #[test]
    fn round_trips_a_fragment() {
        let encoded = to_object_metadata(&fragment());

        assert_eq!(from_object_metadata(Some(&encoded)), Ok(fragment()));
    }

    #[test]
    fn reads_an_object_written_in_the_pre_sync_format() {
        // What the pre-v0.15.0 `lore-aws` encoder wrote, built by hand.
        let stored = HashMap::from([(KEY.to_owned(), "8:4096:16384".to_owned())]);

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
            from_object_metadata(Some(&HashMap::new())),
            Err(ObjectMetadataError::Absent)
        );
        assert_eq!(
            from_object_metadata(Some(&HashMap::from([(
                "unrelated".to_owned(),
                "8:1:1".to_owned()
            )]))),
            Err(ObjectMetadataError::Absent)
        );
    }

    #[test]
    fn reports_a_damaged_value_as_malformed_not_absent() {
        let stored = HashMap::from([(KEY.to_owned(), "8:nope:1".to_owned())]);

        assert!(matches!(
            from_object_metadata(Some(&stored)),
            Err(ObjectMetadataError::Malformed(_))
        ));
    }
}
