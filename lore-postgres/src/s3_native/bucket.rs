// SPDX-FileCopyrightText: 2026 Tideshift Labs
// SPDX-License-Identifier: MIT
//! The bucket-level S3 reads that `lore-aws`'s client does not make.
//!
//! - `GetBucketVersioning`: the governed transport and clean init both refuse a bucket that has
//!   ever had versioning on.
//! - One page of `ListObjectsV2`, `ListObjectVersions` and `ListMultipartUploads`: clean init asks
//!   each for one entry and refuses on any. The governed transport lists the versions of one key.
//!
//! Each operation is a query string and a parser. [`super::one_shot::OneShotS3`] sends them. The
//! parsers read with `lore-aws`'s public pull reader and fail closed: a body that is not the
//! expected document, a flag that is not `true` or `false`, or a page with more entries than S3
//! puts on one page is an error, never a default.
use std::borrow::Cow;
use std::fmt::Write as _;

use lore_aws::aws::sign::percent_encode_into;
use lore_aws::aws::xml::XmlError;
use lore_aws::aws::xml::XmlEvent;
use lore_aws::aws::xml::XmlReader;

/// The most entries one listing page may hold: S3's largest `max-keys`.
///
/// A page naming more is not an S3 answer. Reading all of it would let the body choose how much
/// this process allocates.
pub const MAX_ENTRIES_PER_PAGE: usize = 1_000;

/// Why a bucket-level response could not be read.
#[derive(Debug, PartialEq, thiserror::Error)]
pub enum BucketXmlError {
    #[error("the response body is not UTF-8")]
    NotUtf8,
    #[error("the response body is empty")]
    Empty,
    #[error(transparent)]
    Xml(#[from] XmlError),
    #[error("<{element}> holds {value:?}, not true or false")]
    NotBool { element: String, value: String },
    #[error("<{element}> holds {value:?}, not a count")]
    NotCount { element: String, value: String },
}

/// A bucket's versioning state, as `GetBucketVersioning` reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BucketVersioning {
    /// No `<Status>`: versioning was never turned on. The only state that proves a key has one
    /// version.
    NeverEnabled,
    Enabled,
    /// Off now, but versions written while it was on can remain.
    Suspended,
    /// A status this build does not know, kept as sent.
    Other(String),
}

/// One version, or delete marker, in a `ListObjectVersions` page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedVersion {
    pub key: String,
    /// `None` only when the listing carried an empty id. An object written with versioning off
    /// has the literal id `null`.
    pub version_id: Option<String>,
    pub is_latest: bool,
    pub is_delete_marker: bool,
}

/// One page of `ListObjectVersions`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VersionsPage {
    pub versions: Vec<ListedVersion>,
    pub truncated: bool,
}

impl VersionsPage {
    /// The versions of exactly `key`: a listing is by prefix.
    pub fn versions_of<'a>(&'a self, key: &'a str) -> impl Iterator<Item = &'a ListedVersion> {
        self.versions
            .iter()
            .filter(move |version| version.key == key)
    }
}

/// One page of `ListObjectsV2`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ObjectsPage {
    /// How many `<Contents>` entries the page holds.
    pub contents: usize,
    /// The page's `<KeyCount>`, when it sent one.
    pub key_count: Option<u64>,
    pub truncated: bool,
}

/// One page of `ListMultipartUploads`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UploadsPage {
    /// How many `<Upload>` entries the page holds.
    pub uploads: usize,
    pub truncated: bool,
}

/// The `GetBucketVersioning` query.
pub const VERSIONING_QUERY: &str = "versioning";

/// The query for one page of `ListObjectsV2`, at most `max_keys` entries.
pub fn objects_query(max_keys: u32) -> String {
    let mut query = String::from("list-type=2&max-keys=");
    let _ = write!(query, "{max_keys}");
    query
}

/// The query for one page of `ListObjectVersions`, at most `max_keys` entries, under `prefix`
/// when one is given.
///
/// The signer sorts the parameters and supplies the `=` for the valueless `versions` flag, so the
/// order here does not matter.
pub fn versions_query(prefix: Option<&str>, max_keys: Option<u32>) -> String {
    let mut query = String::from("versions");
    if let Some(max_keys) = max_keys {
        let _ = write!(query, "&max-keys={max_keys}");
    }
    if let Some(prefix) = prefix {
        query.push_str("&prefix=");
        percent_encode_into(&mut query, prefix, false);
    }
    query
}

/// The query for one page of `ListMultipartUploads`, at most `max_uploads` entries.
pub fn uploads_query(max_uploads: u32) -> String {
    let mut query = String::from("uploads&max-uploads=");
    let _ = write!(query, "{max_uploads}");
    query
}

/// Read a `GetBucketVersioning` answer.
///
/// An empty body is refused rather than read as "never enabled". A body cut short must not attest
/// a bucket as safe.
pub fn parse_bucket_versioning(body: &[u8]) -> Result<BucketVersioning, BucketXmlError> {
    let mut reader = reader_over(body)?;
    open_root(&mut reader, "VersioningConfiguration")?;

    let mut status = None;
    loop {
        match reader.next_event()? {
            Some(XmlEvent::Open(name)) => match local_name(name) {
                "Status" => status = Some(read_text(&mut reader, name)?.trim().to_owned()),
                // `MfaDelete`, or anything a later API version adds.
                _ => skip_element(&mut reader, name)?,
            },
            Some(XmlEvent::Close(closed)) => {
                close_root(&mut reader, closed, "VersioningConfiguration")?;
                break;
            }
            Some(XmlEvent::Text(_)) => {}
            None => return Err(XmlError::ExpectedText("VersioningConfiguration".to_owned()).into()),
        }
    }

    Ok(match status.as_deref() {
        None => BucketVersioning::NeverEnabled,
        Some("Enabled") => BucketVersioning::Enabled,
        Some("Suspended") => BucketVersioning::Suspended,
        Some(other) => BucketVersioning::Other(other.to_owned()),
    })
}

/// Read one `ListObjectVersions` page.
pub fn parse_versions_page(body: &[u8]) -> Result<VersionsPage, BucketXmlError> {
    let mut reader = reader_over(body)?;
    open_root(&mut reader, "ListVersionsResult")?;

    let mut page = VersionsPage::default();
    loop {
        match reader.next_event()? {
            Some(XmlEvent::Open(name)) => match local_name(name) {
                local @ ("Version" | "DeleteMarker") => {
                    check_room(page.versions.len(), local)?;
                    let marker = local == "DeleteMarker";
                    page.versions.push(read_version(&mut reader, marker)?);
                }
                "IsTruncated" => page.truncated = read_bool(&mut reader, name)?,
                _ => skip_element(&mut reader, name)?,
            },
            Some(XmlEvent::Close(closed)) => {
                close_root(&mut reader, closed, "ListVersionsResult")?;
                return Ok(page);
            }
            Some(XmlEvent::Text(_)) => {}
            None => return Err(XmlError::ExpectedText("ListVersionsResult".to_owned()).into()),
        }
    }
}

/// Read one `ListObjectsV2` page.
pub fn parse_objects_page(body: &[u8]) -> Result<ObjectsPage, BucketXmlError> {
    let mut reader = reader_over(body)?;
    open_root(&mut reader, "ListBucketResult")?;

    let mut page = ObjectsPage::default();
    loop {
        match reader.next_event()? {
            Some(XmlEvent::Open(name)) => match local_name(name) {
                "Contents" => {
                    check_room(page.contents, "Contents")?;
                    page.contents += 1;
                    skip_element(&mut reader, name)?;
                }
                "KeyCount" => page.key_count = Some(read_count(&mut reader, name)?),
                "IsTruncated" => page.truncated = read_bool(&mut reader, name)?,
                _ => skip_element(&mut reader, name)?,
            },
            Some(XmlEvent::Close(closed)) => {
                close_root(&mut reader, closed, "ListBucketResult")?;
                return Ok(page);
            }
            Some(XmlEvent::Text(_)) => {}
            None => return Err(XmlError::ExpectedText("ListBucketResult".to_owned()).into()),
        }
    }
}

/// Read one `ListMultipartUploads` page.
pub fn parse_uploads_page(body: &[u8]) -> Result<UploadsPage, BucketXmlError> {
    let mut reader = reader_over(body)?;
    open_root(&mut reader, "ListMultipartUploadsResult")?;

    let mut page = UploadsPage::default();
    loop {
        match reader.next_event()? {
            Some(XmlEvent::Open(name)) => match local_name(name) {
                "Upload" => {
                    check_room(page.uploads, "Upload")?;
                    page.uploads += 1;
                    skip_element(&mut reader, name)?;
                }
                "IsTruncated" => page.truncated = read_bool(&mut reader, name)?,
                _ => skip_element(&mut reader, name)?,
            },
            Some(XmlEvent::Close(closed)) => {
                close_root(&mut reader, closed, "ListMultipartUploadsResult")?;
                return Ok(page);
            }
            Some(XmlEvent::Text(_)) => {}
            None => {
                return Err(XmlError::ExpectedText("ListMultipartUploadsResult".to_owned()).into());
            }
        }
    }
}

/// A reader over `body`, refusing a body that is not text or holds nothing.
fn reader_over(body: &[u8]) -> Result<XmlReader<'_>, BucketXmlError> {
    let text = std::str::from_utf8(body).map_err(|_not_utf8| BucketXmlError::NotUtf8)?;
    if text.trim().is_empty() {
        return Err(BucketXmlError::Empty);
    }
    Ok(XmlReader::new(text))
}

/// Consume the document's root element, which must be `expected`.
fn open_root(reader: &mut XmlReader<'_>, expected: &str) -> Result<(), XmlError> {
    let root = loop {
        match reader.next_event()? {
            Some(XmlEvent::Open(name)) => break name,
            Some(XmlEvent::Text(_)) => {}
            Some(XmlEvent::Close(_)) | None => return Err(XmlError::NoRoot),
        }
    };
    if local_name(root) != expected {
        return Err(XmlError::UnexpectedElement {
            expected: expected.to_owned(),
            found: root.to_owned(),
        });
    }
    Ok(())
}

/// Accept the root's close: it must name the root, and nothing but layout may follow it.
///
/// The pull reader does not match close tags to open ones. Without this check a stray close tag
/// ends the document early, and whatever follows it, such as `<Status>Enabled</Status>`, is never
/// read. That would attest a versioned bucket as never versioned.
fn close_root(reader: &mut XmlReader<'_>, closed: &str, root: &str) -> Result<(), XmlError> {
    if local_name(closed) != root {
        return Err(unexpected_close(root, closed));
    }
    match reader.next_event()? {
        None => Ok(()),
        Some(XmlEvent::Open(name) | XmlEvent::Close(name)) => Err(XmlError::UnexpectedElement {
            expected: "the end of the document".to_owned(),
            found: name.to_owned(),
        }),
        Some(XmlEvent::Text(text)) => Err(XmlError::UnexpectedElement {
            expected: "the end of the document".to_owned(),
            found: text.into_owned(),
        }),
    }
}

/// Discard the element `name` just opened, up to and including its own close.
///
/// Not `XmlReader::skip_element`: that one counts depth and ignores close names. So a stray close
/// inside a skipped element can end it early, or end the root, and what follows is read at the
/// wrong level. Here every close must name the element it closes.
fn skip_element(reader: &mut XmlReader<'_>, name: &str) -> Result<(), XmlError> {
    let mut open: Vec<&str> = vec![local_name(name)];
    while let Some(expected) = open.last().copied() {
        match reader.next_event()? {
            Some(XmlEvent::Open(child)) => open.push(local_name(child)),
            Some(XmlEvent::Close(closed)) => {
                if local_name(closed) != expected {
                    return Err(unexpected_close(expected, closed));
                }
                open.pop();
            }
            Some(XmlEvent::Text(_)) => {}
            None => return Err(XmlError::ExpectedText(name.to_owned())),
        }
    }
    Ok(())
}

/// The text of the leaf element `name` just opened, up to and including its own close.
///
/// Not `XmlReader::text`: that one accepts any close tag and skips nested elements. A leaf here
/// must hold text only, and its close must name it.
fn read_text<'a>(reader: &mut XmlReader<'a>, name: &str) -> Result<Cow<'a, str>, XmlError> {
    let mut text = Cow::Borrowed("");
    loop {
        match reader.next_event()? {
            Some(XmlEvent::Text(piece)) if text.is_empty() => text = piece,
            Some(XmlEvent::Text(piece)) => text.to_mut().push_str(&piece),
            Some(XmlEvent::Close(closed)) => {
                if local_name(closed) != local_name(name) {
                    return Err(unexpected_close(local_name(name), closed));
                }
                return Ok(text);
            }
            Some(XmlEvent::Open(child)) => {
                return Err(XmlError::UnexpectedElement {
                    expected: format!("text inside <{name}>"),
                    found: child.to_owned(),
                });
            }
            None => return Err(XmlError::ExpectedText(name.to_owned())),
        }
    }
}

/// A close tag that does not close the element open at this level.
fn unexpected_close(expected: &str, closed: &str) -> XmlError {
    XmlError::UnexpectedElement {
        expected: format!("/{expected}"),
        found: format!("/{closed}"),
    }
}

/// Refuse an entry past the page cap.
fn check_room(held: usize, element: &str) -> Result<(), XmlError> {
    if held >= MAX_ENTRIES_PER_PAGE {
        return Err(XmlError::TooMany {
            element: element.to_owned(),
            limit: MAX_ENTRIES_PER_PAGE,
        });
    }
    Ok(())
}

/// One `<Version>` or `<DeleteMarker>`, up to and including its close.
fn read_version(
    reader: &mut XmlReader<'_>,
    is_delete_marker: bool,
) -> Result<ListedVersion, BucketXmlError> {
    let mut version = ListedVersion {
        key: String::new(),
        version_id: None,
        is_latest: false,
        is_delete_marker,
    };
    loop {
        match reader.next_event()? {
            Some(XmlEvent::Open(field)) => match local_name(field) {
                "Key" => version.key = read_text(reader, field)?.into_owned(),
                "VersionId" => {
                    let id = read_text(reader, field)?;
                    version.version_id = (!id.is_empty()).then(|| id.into_owned());
                }
                "IsLatest" => version.is_latest = read_bool(reader, field)?,
                _ => skip_element(reader, field)?,
            },
            Some(XmlEvent::Close(closed)) => {
                let expected = if is_delete_marker {
                    "DeleteMarker"
                } else {
                    "Version"
                };
                if local_name(closed) != expected {
                    return Err(unexpected_close(expected, closed).into());
                }
                return Ok(version);
            }
            Some(XmlEvent::Text(_)) => {}
            None => return Err(XmlError::ExpectedText("Version".to_owned()).into()),
        }
    }
}

/// The text of the element just opened, as a strict `true` or `false`.
fn read_bool(reader: &mut XmlReader<'_>, element: &str) -> Result<bool, BucketXmlError> {
    let text: Cow<'_, str> = read_text(reader, element)?;
    match text.trim() {
        "true" => Ok(true),
        "false" => Ok(false),
        other => Err(BucketXmlError::NotBool {
            element: element.to_owned(),
            value: other.to_owned(),
        }),
    }
}

/// The text of the element just opened, as a count.
fn read_count(reader: &mut XmlReader<'_>, element: &str) -> Result<u64, BucketXmlError> {
    let text = read_text(reader, element)?;
    text.trim()
        .parse()
        .map_err(|_not_a_count| BucketXmlError::NotCount {
            element: element.to_owned(),
            value: text.trim().to_owned(),
        })
}

/// An element name without its namespace prefix.
fn local_name(name: &str) -> &str {
    name.rsplit_once(':').map_or(name, |(_, local)| local)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NS: &str = "http://s3.amazonaws.com/doc/2006-03-01/";

    fn versioning(inner: &str) -> String {
        format!("<VersioningConfiguration xmlns=\"{NS}\">{inner}</VersioningConfiguration>")
    }

    #[test]
    fn a_self_closing_configuration_is_never_enabled() {
        let body = format!("<VersioningConfiguration xmlns=\"{NS}\"/>");
        assert_eq!(
            parse_bucket_versioning(body.as_bytes()),
            Ok(BucketVersioning::NeverEnabled)
        );
    }

    #[test]
    fn reads_each_versioning_status() {
        let cases = [
            ("Enabled", BucketVersioning::Enabled),
            ("Suspended", BucketVersioning::Suspended),
            ("Paused", BucketVersioning::Other("Paused".to_owned())),
        ];
        for (status, expected) in cases {
            let body = versioning(&format!("<Status>{status}</Status>"));
            assert_eq!(parse_bucket_versioning(body.as_bytes()), Ok(expected));
        }
    }

    #[test]
    fn reads_versioning_after_an_xml_prolog_and_past_unknown_children() {
        let body = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n{}",
            versioning("<MfaDelete>Disabled</MfaDelete><Status>Enabled</Status>")
        );
        assert_eq!(
            parse_bucket_versioning(body.as_bytes()),
            Ok(BucketVersioning::Enabled)
        );
    }

    #[test]
    fn an_empty_versioning_body_is_refused_not_attested() {
        assert_eq!(parse_bucket_versioning(b""), Err(BucketXmlError::Empty));
        assert_eq!(
            parse_bucket_versioning(b"  \n "),
            Err(BucketXmlError::Empty)
        );
    }

    #[test]
    fn a_wrong_root_or_a_non_utf8_body_is_refused() {
        assert!(matches!(
            parse_bucket_versioning(b"<Error><Code>X</Code></Error>"),
            Err(BucketXmlError::Xml(XmlError::UnexpectedElement { .. }))
        ));
        assert_eq!(
            parse_bucket_versioning(&[0xff, 0xfe, 0x3c]),
            Err(BucketXmlError::NotUtf8)
        );
    }

    #[test]
    fn a_truncated_versioning_body_is_refused() {
        let body = format!("<VersioningConfiguration xmlns=\"{NS}\"><Status>Enab");
        assert!(parse_bucket_versioning(body.as_bytes()).is_err());
    }

    fn versions_page(entries: &str, truncated: &str) -> String {
        format!(
            "<?xml version=\"1.0\"?><ListVersionsResult xmlns=\"{NS}\"><Name>b</Name>\
             <IsTruncated>{truncated}</IsTruncated>{entries}</ListVersionsResult>"
        )
    }

    #[test]
    fn reads_versions_and_delete_markers() {
        let body = versions_page(
            "<Version><Key>a</Key><VersionId>null</VersionId><IsLatest>true</IsLatest>\
             <Size>3</Size></Version>\
             <DeleteMarker><Key>ab</Key><VersionId>v2</VersionId><IsLatest>false</IsLatest>\
             </DeleteMarker>\
             <Version><Key>a</Key><VersionId></VersionId><IsLatest>false</IsLatest></Version>",
            "false",
        );
        let page = parse_versions_page(body.as_bytes()).unwrap();

        assert!(!page.truncated);
        assert_eq!(page.versions.len(), 3);
        assert_eq!(
            page.versions[0],
            ListedVersion {
                key: "a".to_owned(),
                version_id: Some("null".to_owned()),
                is_latest: true,
                is_delete_marker: false,
            }
        );
        assert!(page.versions[1].is_delete_marker);
        assert_eq!(page.versions[1].version_id.as_deref(), Some("v2"));
        assert!(!page.versions[1].is_latest);
        assert_eq!(page.versions[2].version_id, None);
        // The listing is by prefix, so `versions_of` keeps the exact key only.
        let of_a: Vec<_> = page.versions_of("a").collect();
        assert_eq!(of_a.len(), 2);
        assert!(of_a.iter().all(|version| version.key == "a"));
    }

    #[test]
    fn reads_the_truncation_flag_and_refuses_a_non_boolean_one() {
        let truncated = versions_page("", "true");
        assert!(parse_versions_page(truncated.as_bytes()).unwrap().truncated);

        let bad = versions_page("", "maybe");
        assert_eq!(
            parse_versions_page(bad.as_bytes()),
            Err(BucketXmlError::NotBool {
                element: "IsTruncated".to_owned(),
                value: "maybe".to_owned(),
            })
        );
    }

    #[test]
    fn refuses_a_versions_page_over_the_cap() {
        let entry = "<Version><Key>k</Key><VersionId>v</VersionId></Version>";
        let at_cap = versions_page(&entry.repeat(MAX_ENTRIES_PER_PAGE), "false");
        assert_eq!(
            parse_versions_page(at_cap.as_bytes())
                .unwrap()
                .versions
                .len(),
            MAX_ENTRIES_PER_PAGE
        );

        let over = versions_page(&entry.repeat(MAX_ENTRIES_PER_PAGE + 1), "false");
        assert!(matches!(
            parse_versions_page(over.as_bytes()),
            Err(BucketXmlError::Xml(XmlError::TooMany { .. }))
        ));
    }

    #[test]
    fn a_versions_page_with_the_wrong_root_or_no_body_is_refused() {
        assert_eq!(parse_versions_page(b""), Err(BucketXmlError::Empty));
        assert!(parse_versions_page(b"<ListBucketResult/>").is_err());
    }

    #[test]
    fn reads_an_objects_page() {
        let body = format!(
            "<ListBucketResult xmlns=\"{NS}\"><Name>b</Name><KeyCount>2</KeyCount>\
             <IsTruncated>true</IsTruncated>\
             <Contents><Key>a</Key><Size>1</Size></Contents>\
             <Contents><Key>b</Key><Size>2</Size></Contents></ListBucketResult>"
        );
        assert_eq!(
            parse_objects_page(body.as_bytes()),
            Ok(ObjectsPage {
                contents: 2,
                key_count: Some(2),
                truncated: true,
            })
        );

        let empty =
            format!("<ListBucketResult xmlns=\"{NS}\"><KeyCount>0</KeyCount></ListBucketResult>");
        assert_eq!(
            parse_objects_page(empty.as_bytes()),
            Ok(ObjectsPage {
                contents: 0,
                key_count: Some(0),
                truncated: false,
            })
        );
    }

    #[test]
    fn refuses_a_key_count_that_is_not_a_number() {
        let body = "<ListBucketResult><KeyCount>many</KeyCount></ListBucketResult>";
        assert!(matches!(
            parse_objects_page(body.as_bytes()),
            Err(BucketXmlError::NotCount { .. })
        ));
    }

    #[test]
    fn reads_an_uploads_page() {
        let body = format!(
            "<ListMultipartUploadsResult xmlns=\"{NS}\"><IsTruncated>false</IsTruncated>\
             <Upload><Key>a</Key><UploadId>1</UploadId></Upload>\
             <Upload><Key>b</Key><UploadId>2</UploadId></Upload>\
             <Upload><Key>c</Key><UploadId>3</UploadId></Upload></ListMultipartUploadsResult>"
        );
        assert_eq!(
            parse_uploads_page(body.as_bytes()),
            Ok(UploadsPage {
                uploads: 3,
                truncated: false,
            })
        );
        assert!(parse_uploads_page(b"<ListMultipartUploadsResult><IsTruncated>1</IsTruncated></ListMultipartUploadsResult>").is_err());
    }

    #[test]
    fn a_structurally_broken_versioning_document_is_refused() {
        let bodies = [
            // A self-closed root, then a status that must not be read as the answer.
            "<VersioningConfiguration/><Status>Enabled</Status>",
            // A stray close ends the document early; the status after it would be skipped.
            "<VersioningConfiguration></MfaDelete><Status>Enabled</Status></VersioningConfiguration>",
            // Trailing content after the root close.
            "<VersioningConfiguration></VersioningConfiguration><Status>Enabled</Status>",
            "<VersioningConfiguration></VersioningConfiguration>trailing",
        ];
        for body in bodies {
            assert!(
                parse_bucket_versioning(body.as_bytes()).is_err(),
                "must fail closed: {body}"
            );
        }
        // Layout after the root is not content.
        assert_eq!(
            parse_bucket_versioning(b"<VersioningConfiguration/>\n"),
            Ok(BucketVersioning::NeverEnabled)
        );
    }

    #[test]
    fn a_listing_with_content_after_the_root_close_is_refused() {
        let objects = "<ListBucketResult><KeyCount>0</KeyCount></ListBucketResult>\
                       <Contents><Key>a</Key></Contents>";
        assert!(parse_objects_page(objects.as_bytes()).is_err());
        let trailing = "<ListBucketResult><KeyCount>0</KeyCount></ListBucketResult>junk";
        assert!(parse_objects_page(trailing.as_bytes()).is_err());
        let uploads = "<ListMultipartUploadsResult></ListMultipartUploadsResult><Upload/>";
        assert!(parse_uploads_page(uploads.as_bytes()).is_err());
        let versions = "<ListVersionsResult></ListVersionsResult><Version><Key>a</Key></Version>";
        assert!(parse_versions_page(versions.as_bytes()).is_err());
    }

    #[test]
    fn a_version_whose_close_names_another_element_is_refused() {
        let body = "<ListVersionsResult><Version><Key>a</Key></DeleteMarker>\
                    </ListVersionsResult>";
        assert!(parse_versions_page(body.as_bytes()).is_err());
    }
    #[test]
    fn a_mismatched_close_inside_a_skipped_element_is_refused() {
        let bodies = [
            // The reviewer's probe: a close that does not name the open child.
            "<VersioningConfiguration><MfaDelete><X><Status>Enabled</Status></MfaDelete>\
             </VersioningConfiguration></VersioningConfiguration>",
            // A leaf whose close names another element.
            "<VersioningConfiguration><Status>Enabled</X></VersioningConfiguration>",
            // A child element inside a leaf.
            "<VersioningConfiguration><Status><X/>Enabled</Status></VersioningConfiguration>",
        ];
        for body in bodies {
            assert!(
                parse_bucket_versioning(body.as_bytes()).is_err(),
                "must fail closed: {body}"
            );
        }
    }

    #[test]
    fn a_stray_close_inside_a_skipped_contents_is_refused() {
        let body = "<ListBucketResult><Contents><Key>a</ListBucketResult></Contents>\
                    <KeyCount>1</KeyCount></ListBucketResult>";
        assert!(parse_objects_page(body.as_bytes()).is_err());
        let early = "<ListBucketResult><Contents></ListBucketResult><KeyCount>0</KeyCount>";
        assert!(parse_objects_page(early.as_bytes()).is_err());
    }

    #[test]
    fn well_formed_nested_skipped_elements_still_parse() {
        let body = "<ListBucketResult><Contents><Key>a</Key><Owner><ID>x</ID></Owner></Contents>\
                    <KeyCount>1</KeyCount><IsTruncated>false</IsTruncated></ListBucketResult>";
        assert_eq!(
            parse_objects_page(body.as_bytes()),
            Ok(ObjectsPage {
                contents: 1,
                key_count: Some(1),
                truncated: false,
            })
        );
        let versioning = "<VersioningConfiguration><MfaDelete><A><B>x</B></A></MfaDelete>\
                          <Status>Enabled</Status></VersioningConfiguration>";
        assert_eq!(
            parse_bucket_versioning(versioning.as_bytes()),
            Ok(BucketVersioning::Enabled)
        );
    }
    #[test]
    fn builds_the_listing_queries() {
        assert_eq!(VERSIONING_QUERY, "versioning");
        assert_eq!(objects_query(1), "list-type=2&max-keys=1");
        assert_eq!(uploads_query(1), "uploads&max-uploads=1");
        assert_eq!(versions_query(None, None), "versions");
        assert_eq!(versions_query(None, Some(5)), "versions&max-keys=5");
        assert_eq!(
            versions_query(Some("a b/c"), Some(1)),
            "versions&max-keys=1&prefix=a%20b%2Fc"
        );
    }
}
