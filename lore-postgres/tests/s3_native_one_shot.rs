// SPDX-FileCopyrightText: 2026 Tideshift Labs
// SPDX-License-Identifier: MIT
//! `s3_native::one_shot::OneShotS3` against a local stub HTTP server.
//!
//! The stub is a `TcpListener` on `127.0.0.1:0` that records every request it receives and answers
//! from a canned list. Each case asserts BOTH the `issued` count and the result, and, where the
//! point is "never resent", the number of requests the stub actually saw. The count is what the
//! governed transport charges and attests, so a resend or a wrong count is the bug these tests
//! exist to catch.
//!
//! No live S3 or Postgres is needed. The optional live test at the end is `#[ignore]` and reads
//! `LORE_TEST_S3_ENDPOINT` / `LORE_TEST_S3_BUCKET`.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::Mutex;
use std::time::Duration;
use std::time::Instant;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use bytes::Bytes;
use lore_aws::aws::creds::CachedCredentials;
use lore_aws::aws::creds::Credentials;
use lore_aws::aws::creds::StaticProvider;
use lore_aws::aws::error::AwsCallError;
use lore_aws::aws::error::TransportError;
use lore_aws::aws::http::HttpClient;
use lore_aws::aws::item::ByteStr;
use lore_aws::aws::s3::ObjectMetadata;
use lore_aws::clients::HttpClientSettings;
use lore_fragment_provider::ProviderAttemptOutcome;
use lore_postgres::s3_native::OneShotS3;
use lore_postgres::s3_native::bucket::BucketVersioning;
use lore_postgres::s3_native::classify::S3CallError;
use lore_postgres::s3_native::classify::is_precondition_failed;
use lore_postgres::s3_native::classify::is_retryable;
use lore_postgres::s3_native::metadata;
use tokio::io::AsyncReadExt as _;
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpListener;
use tokio::net::TcpStream;
use url::Url;

// ---------------------------------------------------------------------------------------------
// The stub server
// ---------------------------------------------------------------------------------------------

/// One request the stub received.
#[derive(Debug, Clone)]
struct Recorded {
    method: String,
    /// Path and query, as sent.
    target: String,
    /// Header names lowercased.
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

impl Recorded {
    fn path(&self) -> &str {
        self.target.split('?').next().unwrap_or_default()
    }

    /// The query parameters, with a valueless `name=` normalized to `name`.
    fn query_params(&self) -> Vec<String> {
        let Some((_, query)) = self.target.split_once('?') else {
            return Vec::new();
        };
        let mut params: Vec<String> = query
            .split('&')
            .map(|param| param.trim_end_matches('=').to_owned())
            .collect();
        params.sort();
        params
    }
}

/// What the stub does with a request.
#[derive(Debug, Clone)]
enum Reply {
    Respond {
        status: u16,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    },
    /// Read the request and never answer.
    Hang,
}

impl Reply {
    fn ok(body: &str) -> Self {
        Self::status(200, body)
    }

    fn status(status: u16, body: &str) -> Self {
        Self::Respond {
            status,
            headers: Vec::new(),
            body: body.as_bytes().to_vec(),
        }
    }

    fn with_header(mut self, name: &str, value: &str) -> Self {
        if let Self::Respond { headers, .. } = &mut self {
            headers.push((name.to_owned(), value.to_owned()));
        }
        self
    }
}

struct Stub {
    port: u16,
    log: Arc<Mutex<Vec<Recorded>>>,
    accept: tokio::task::JoinHandle<()>,
}

impl Drop for Stub {
    fn drop(&mut self) {
        self.accept.abort();
    }
}

impl Stub {
    /// Serve `replies` in request order. The last one repeats.
    fn start(replies: Vec<Reply>) -> Self {
        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        std_listener.set_nonblocking(true).unwrap();
        let port = std_listener.local_addr().unwrap().port();
        let log = Arc::new(Mutex::new(Vec::new()));
        let replies = Arc::new(replies);

        let accept = {
            let log = Arc::clone(&log);
            lore_base::lore_spawn!(async move {
                let listener = TcpListener::from_std(std_listener).unwrap();
                loop {
                    let Ok((stream, _)) = listener.accept().await else {
                        return;
                    };
                    let log = Arc::clone(&log);
                    let replies = Arc::clone(&replies);
                    lore_base::lore_spawn!(async move {
                        serve_connection(stream, log, replies).await;
                    });
                }
            })
        };

        Self { port, log, accept }
    }

    fn url(&self) -> Url {
        Url::parse(&format!("http://127.0.0.1:{}", self.port)).unwrap()
    }

    fn requests(&self) -> Vec<Recorded> {
        self.log.lock().unwrap().clone()
    }

    /// The request count, after a short settle so a late resend would still be counted.
    async fn settled_count(&self) -> usize {
        tokio::time::sleep(Duration::from_millis(150)).await;
        self.requests().len()
    }
}

async fn serve_connection(
    mut stream: TcpStream,
    log: Arc<Mutex<Vec<Recorded>>>,
    replies: Arc<Vec<Reply>>,
) {
    while let Some(request) = read_request(&mut stream).await {
        let reply = {
            let mut log = log.lock().unwrap();
            let index = log.len().min(replies.len() - 1);
            log.push(request.clone());
            replies[index].clone()
        };
        match reply {
            Reply::Hang => std::future::pending::<()>().await,
            Reply::Respond {
                status,
                headers,
                body,
            } => {
                let mut head = format!("HTTP/1.1 {status} Stub\r\nconnection: close\r\n");
                let mut has_length = false;
                for (name, value) in &headers {
                    has_length |= name.eq_ignore_ascii_case("content-length");
                    head.push_str(&format!("{name}: {value}\r\n"));
                }
                if !has_length {
                    head.push_str(&format!("content-length: {}\r\n", body.len()));
                }
                head.push_str("\r\n");
                let _ = stream.write_all(head.as_bytes()).await;
                if request.method != "HEAD" {
                    let _ = stream.write_all(&body).await;
                }
                let _ = stream.flush().await;
                return;
            }
        }
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

async fn read_request(stream: &mut TcpStream) -> Option<Recorded> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if let Some(position) = find(&buf, b"\r\n\r\n") {
            break position + 4;
        }
        let read = stream.read(&mut chunk).await.ok()?;
        if read == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..read]);
    };

    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let mut lines = head.split("\r\n");
    let mut first = lines.next()?.split(' ');
    let method = first.next()?.to_owned();
    let target = first.next()?.to_owned();
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_owned());
        }
    }

    let length: usize = headers
        .get("content-length")
        .and_then(|value| value.parse().ok())
        .unwrap_or(0);
    while buf.len() < head_end + length {
        let read = stream.read(&mut chunk).await.ok()?;
        if read == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..read]);
    }

    Some(Recorded {
        method,
        target,
        headers,
        body: buf[head_end..head_end + length].to_vec(),
    })
}

// ---------------------------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------------------------

fn sender(endpoint: Url, timeout: Duration) -> OneShotS3 {
    OneShotS3::new(
        HttpClient::new(&HttpClientSettings::default()).unwrap(),
        Arc::new(CachedCredentials::new(Arc::new(StaticProvider::new(
            Credentials::new("AKID", "SECRET", None, None),
        )))),
        Arc::from("us-east-1"),
        endpoint,
        timeout,
        "bucket".into(),
        true,
    )
}

fn sender_for(stub: &Stub) -> OneShotS3 {
    sender(stub.url(), Duration::from_secs(10))
}

fn metadata_of(pairs: &[(&str, &str)]) -> ObjectMetadata {
    let mut metadata = ObjectMetadata::new();
    for (name, value) in pairs {
        metadata.insert(ByteStr::copy_from_str(name), ByteStr::copy_from_str(value));
    }
    metadata
}

fn service_status(error: &S3CallError) -> u16 {
    error
        .as_service_error()
        .expect("a service error")
        .status
        .as_u16()
}

fn sha256_hex(body: &[u8]) -> String {
    hex::encode(ring::digest::digest(&ring::digest::SHA256, body))
}

const SLOW_DOWN: &str = "<?xml version=\"1.0\"?><Error><Code>SlowDown</Code>\
                         <Message>Please reduce your request rate.</Message>\
                         <RequestId>R1</RequestId></Error>";

// ---------------------------------------------------------------------------------------------
// (a) A success reads back what the service sent
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn head_reads_metadata_and_length_and_issues_one_request() {
    let stub = Stub::start(vec![
        Reply::ok("")
            .with_header("x-amz-meta-lore-fragment", "8:4096:16384")
            .with_header("content-length", "42"),
    ]);

    let call = sender_for(&stub).head_object("frag/abc").await;

    assert_eq!(call.issued, 1);
    assert_eq!(call.outcome(), ProviderAttemptOutcome::Decisive);
    let head = call.result.expect("200 is a success");
    assert_eq!(head.content_length, Some(42));
    assert_eq!(
        metadata::to_pairs(&head.metadata),
        vec![("lore-fragment".to_owned(), "8:4096:16384".to_owned())]
    );
    let seen = stub.requests();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].method, "HEAD");
    assert_eq!(seen[0].path(), "/bucket/frag/abc");
}

#[tokio::test]
async fn get_reads_the_body_and_metadata() {
    let stub = Stub::start(vec![
        Reply::ok("payload-bytes").with_header("x-amz-meta-lore-fragment", "8:13:13"),
    ]);

    let call = sender_for(&stub).get_object("k").await;

    assert_eq!(call.issued, 1);
    let got = call.result.expect("200 is a success");
    assert_eq!(got.bytes.as_ref(), b"payload-bytes");
    assert_eq!(metadata::to_pairs(&got.metadata).len(), 1);
    assert_eq!(stub.requests()[0].method, "GET");
}

// ---------------------------------------------------------------------------------------------
// (b) A service error is classified and never resent
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_503_slow_down_is_retryable_and_sent_exactly_once() {
    let stub = Stub::start(vec![Reply::status(503, SLOW_DOWN)]);

    let call = sender_for(&stub).head_object("k").await;

    assert_eq!(call.issued, 1);
    let outcome = call.outcome();
    let error = call.result.expect_err("503 is a failure");
    assert!(matches!(error, AwsCallError::Service(_)));
    assert_eq!(service_status(&error), 503);
    assert!(is_retryable(&error));
    assert_eq!(outcome, ProviderAttemptOutcome::Decisive);
    assert_eq!(stub.settled_count().await, 1, "the sender must not resend");
}

#[tokio::test]
async fn a_500_with_no_body_is_retryable_and_sent_exactly_once() {
    let stub = Stub::start(vec![Reply::status(500, "")]);

    let call = sender_for(&stub).get_object("k").await;

    assert_eq!(call.issued, 1);
    let outcome = call.outcome();
    let error = call.result.expect_err("500 is a failure");
    assert_eq!(service_status(&error), 500);
    assert_eq!(outcome, ProviderAttemptOutcome::Decisive);
    assert!(is_retryable(&error));
    assert_eq!(stub.settled_count().await, 1, "the sender must not resend");
}

#[tokio::test]
async fn a_501_is_a_failure_that_is_not_retryable() {
    let stub = Stub::start(vec![Reply::status(501, "")]);

    let call = sender_for(&stub).head_object("k").await;

    assert_eq!(call.issued, 1);
    assert!(!is_retryable(&call.result.expect_err("501 is a failure")));
    assert_eq!(stub.settled_count().await, 1);
}

// ---------------------------------------------------------------------------------------------
// (c) Connection refused counts as one conservatively
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_refused_connection_counts_as_issued_and_is_ambiguous() {
    let port = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let endpoint = Url::parse(&format!("http://127.0.0.1:{port}")).unwrap();

    let call = sender(endpoint, Duration::from_secs(10))
        .head_object("k")
        .await;

    assert_eq!(
        call.issued, 1,
        "the bytes may have left; count conservatively"
    );
    let outcome = call.outcome();
    let error = call.result.expect_err("nothing is listening");
    assert!(
        matches!(error, AwsCallError::Transport(TransportError::Io(_))),
        "{error:?}"
    );
    assert_eq!(outcome, ProviderAttemptOutcome::Ambiguous);
}

// ---------------------------------------------------------------------------------------------
// (d) Never sent
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_dot_dot_key_is_never_sent() {
    let stub = Stub::start(vec![Reply::ok("")]);
    let one_shot = sender_for(&stub);

    let refused = [
        {
            let call = one_shot.head_object("a/../b").await;
            (call.issued, call.outcome(), call.result.map(|_| ()))
        },
        {
            let call = one_shot.get_object("./b").await;
            (call.issued, call.outcome(), call.result.map(|_| ()))
        },
        {
            let call = one_shot.delete_object("a/..", None).await;
            (call.issued, call.outcome(), call.result)
        },
    ];
    for (issued, outcome, result) in refused {
        assert_eq!(issued, 0);
        let error = result.expect_err("the key is refused");
        assert!(
            matches!(error, AwsCallError::Transport(TransportError::Build(_))),
            "{error:?}"
        );
        assert_eq!(outcome, ProviderAttemptOutcome::Decisive);
    }
    assert_eq!(
        stub.settled_count().await,
        0,
        "nothing may reach the network"
    );
}

#[tokio::test]
async fn invalid_metadata_on_a_conditional_put_is_never_sent() {
    let stub = Stub::start(vec![Reply::ok("")]);
    let one_shot = sender_for(&stub);

    let bad_name = metadata_of(&[("bad name", "v")]);
    let call = one_shot
        .put_object_if_absent("k", Bytes::from_static(b"x"), &bad_name)
        .await;
    assert_eq!(call.issued, 0);
    assert!(matches!(
        call.result,
        Err(AwsCallError::Transport(TransportError::Build(_)))
    ));

    let bad_value = metadata_of(&[("ok", "line\nbreak")]);
    let call = one_shot
        .put_object_if_absent("k", Bytes::from_static(b"x"), &bad_value)
        .await;
    assert_eq!(call.issued, 0);
    assert!(matches!(
        call.result,
        Err(AwsCallError::Transport(TransportError::Build(_)))
    ));

    assert_eq!(stub.settled_count().await, 0);
}

// ---------------------------------------------------------------------------------------------
// (e) A slow answer is cut at the budget
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_server_that_never_answers_is_cut_at_the_timeout() {
    let stub = Stub::start(vec![Reply::Hang]);
    let one_shot = sender(stub.url(), Duration::from_millis(300));

    let started = Instant::now();
    let call = tokio::time::timeout(Duration::from_secs(5), one_shot.head_object("k"))
        .await
        .expect("the call must return on its own budget");
    let elapsed = started.elapsed();

    assert!(elapsed < Duration::from_secs(2), "took {elapsed:?}");
    assert_eq!(call.issued, 1);
    let outcome = call.outcome();
    let error = call.result.expect_err("no answer");
    assert!(
        matches!(
            error,
            AwsCallError::Timeout | AwsCallError::Transport(TransportError::Io(_))
        ),
        "{error:?}"
    );
    assert_eq!(outcome, ProviderAttemptOutcome::Ambiguous);
    assert_eq!(stub.settled_count().await, 1, "a timeout must not resend");
}

// ---------------------------------------------------------------------------------------------
// (f) A spent budget is never sent
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_zero_timeout_is_never_sent() {
    let stub = Stub::start(vec![Reply::ok("")]);
    let one_shot = sender(stub.url(), Duration::ZERO);

    let call = one_shot.head_object("k").await;

    assert_eq!(call.issued, 0);
    assert_eq!(call.outcome(), ProviderAttemptOutcome::Decisive);
    assert!(matches!(call.result, Err(AwsCallError::Timeout)));
    assert_eq!(stub.settled_count().await, 0);
}

#[tokio::test]
async fn a_request_shed_by_the_connection_limit_is_never_sent() {
    let stub = Stub::start(vec![Reply::Hang]);
    let http = HttpClient::new(&HttpClientSettings {
        max_connections: std::num::NonZeroUsize::new(1),
        connection_acquire_timeout_millis: Some(0),
        ..HttpClientSettings::default()
    })
    .unwrap();
    let one_shot = OneShotS3::new(
        http,
        Arc::new(CachedCredentials::new(Arc::new(StaticProvider::new(
            Credentials::new("AKID", "SECRET", None, None),
        )))),
        Arc::from("us-east-1"),
        stub.url(),
        Duration::from_millis(1500),
        "bucket".into(),
        true,
    );
    let second = one_shot.clone();

    // The first call holds the only connection against a server that never answers. The second
    // finds none free and is shed before it is sent.
    let (first, shed) = tokio::join!(one_shot.head_object("a"), async move {
        tokio::time::sleep(Duration::from_millis(400)).await;
        second.head_object("b").await
    });

    assert_eq!(shed.issued, 0, "a shed request never reached the network");
    let outcome = shed.outcome();
    let error = shed.result.expect_err("no connection was free");
    assert!(
        matches!(
            error,
            AwsCallError::Transport(TransportError::ConnectionLimit)
        ),
        "{error:?}"
    );
    assert_eq!(outcome, ProviderAttemptOutcome::Decisive);
    assert_eq!(first.issued, 1);
    assert_eq!(
        stub.settled_count().await,
        1,
        "only the first call was sent"
    );
}
#[test]
fn outcome_is_decisive_for_success_unsent_and_service_answers_only() {
    use lore_postgres::s3_native::OneShot;

    let io = || {
        AwsCallError::<lore_aws::aws::error::S3ErrorCode>::Transport(TransportError::Io("x".into()))
    };
    let shot = |issued, result| OneShot { issued, result };

    assert_eq!(shot(1, Ok(())).outcome(), ProviderAttemptOutcome::Decisive);
    assert_eq!(
        shot(0, Err(io())).outcome(),
        ProviderAttemptOutcome::Decisive
    );
    assert_eq!(
        shot(1, Err(io())).outcome(),
        ProviderAttemptOutcome::Ambiguous
    );
    assert_eq!(
        shot(1, Err(AwsCallError::Timeout)).outcome(),
        ProviderAttemptOutcome::Ambiguous
    );
    assert_eq!(
        shot(
            0,
            Err(AwsCallError::<lore_aws::aws::error::S3ErrorCode>::Timeout)
        )
        .outcome(),
        ProviderAttemptOutcome::Decisive
    );
}
// ---------------------------------------------------------------------------------------------
// (g) The conditional PUT
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn put_if_absent_sends_the_signed_conditional_request() {
    let stub = Stub::start(vec![Reply::ok("")]);
    let body = Bytes::from_static(b"fragment payload bytes");
    let metadata = metadata_of(&[("lore-fragment", "8:22:22")]);

    let call = sender_for(&stub)
        .put_object_if_absent("frag/k1", body.clone(), &metadata)
        .await;

    assert_eq!(call.issued, 1);
    call.result.expect("200 is a success");
    let seen = stub.requests();
    assert_eq!(seen.len(), 1);
    let request = &seen[0];
    assert_eq!(request.method, "PUT");
    assert_eq!(request.path(), "/bucket/frag/k1");
    assert_eq!(request.body, body.as_ref());
    assert_eq!(
        request.headers.get("if-none-match").map(String::as_str),
        Some("*")
    );
    assert_eq!(
        request
            .headers
            .get("x-amz-checksum-crc32")
            .map(String::as_str),
        Some(BASE64.encode(crc32fast::hash(&body).to_be_bytes()).as_str())
    );
    assert_eq!(
        request
            .headers
            .get("x-amz-meta-lore-fragment")
            .map(String::as_str),
        Some("8:22:22")
    );
    assert_eq!(
        request
            .headers
            .get("x-amz-content-sha256")
            .map(String::as_str),
        Some(sha256_hex(&body).as_str()),
        "an http endpoint signs the real payload hash"
    );
    let authorization = request.headers.get("authorization").expect("signed");
    assert!(
        authorization.starts_with("AWS4-HMAC-SHA256 Credential=AKID/"),
        "{authorization}"
    );
    assert!(
        authorization.contains("/us-east-1/s3/aws4_request"),
        "{authorization}"
    );
    let signed = authorization
        .split("SignedHeaders=")
        .nth(1)
        .and_then(|rest| rest.split(',').next())
        .expect("a SignedHeaders list");
    let signed: Vec<&str> = signed.split(';').collect();
    // `if-none-match` is NOT in this list: upstream lore-aws's signer signs only `host`,
    // `content-type`, `range` and `x-amz-*`. The header is still sent (asserted above). Reported
    // to the owner as a finding rather than pinned either way here.
    assert!(signed.contains(&"x-amz-checksum-crc32"), "{signed:?}");
    assert!(signed.contains(&"x-amz-meta-lore-fragment"), "{signed:?}");
}

#[tokio::test]
async fn put_if_absent_reads_412_as_the_object_already_there() {
    let stub = Stub::start(vec![Reply::status(
        412,
        "<Error><Code>PreconditionFailed</Code><Message>exists</Message></Error>",
    )]);

    let call = sender_for(&stub)
        .put_object_if_absent("k", Bytes::from_static(b"x"), &ObjectMetadata::new())
        .await;

    assert_eq!(call.issued, 1);
    let outcome = call.outcome();
    let error = call.result.expect_err("412 is a failure");
    assert!(is_precondition_failed(&error));
    assert!(!is_retryable(&error));
    assert_eq!(outcome, ProviderAttemptOutcome::Decisive);
    assert_eq!(stub.settled_count().await, 1);
}

// ---------------------------------------------------------------------------------------------
// (h) Bucket-level reads
// ---------------------------------------------------------------------------------------------

const NS: &str = "http://s3.amazonaws.com/doc/2006-03-01/";

#[tokio::test]
async fn bucket_versioning_sends_the_versioning_query_and_parses_the_answer() {
    let stub = Stub::start(vec![Reply::ok(&format!(
        "<VersioningConfiguration xmlns=\"{NS}\"/>"
    ))]);

    let call = sender_for(&stub).bucket_versioning().await;

    assert_eq!(call.issued, 1);
    assert_eq!(call.result.unwrap(), BucketVersioning::NeverEnabled);
    let seen = stub.requests();
    assert_eq!(seen[0].method, "GET");
    assert_eq!(seen[0].path(), "/bucket");
    assert_eq!(seen[0].query_params(), ["versioning"]);
}

#[tokio::test]
async fn an_empty_versioning_answer_is_an_error_not_never_enabled() {
    let stub = Stub::start(vec![Reply::ok("")]);

    let call = sender_for(&stub).bucket_versioning().await;

    assert_eq!(call.issued, 1);
    assert!(matches!(
        call.result,
        Err(AwsCallError::Transport(TransportError::Protocol(_)))
    ));
}

#[tokio::test]
async fn list_pages_send_the_right_queries_and_parse_the_answers() {
    let stub = Stub::start(vec![
        Reply::ok(&format!(
            "<ListBucketResult xmlns=\"{NS}\"><KeyCount>1</KeyCount>\
             <IsTruncated>true</IsTruncated><Contents><Key>a</Key></Contents></ListBucketResult>"
        )),
        Reply::ok(&format!(
            "<ListMultipartUploadsResult xmlns=\"{NS}\"><IsTruncated>false</IsTruncated>\
             <Upload><Key>u</Key></Upload></ListMultipartUploadsResult>"
        )),
        Reply::ok(&format!(
            "<ListVersionsResult xmlns=\"{NS}\"><IsTruncated>false</IsTruncated>\
             <Version><Key>k</Key><VersionId>v1</VersionId><IsLatest>true</IsLatest></Version>\
             <Version><Key>k2</Key><VersionId>v2</VersionId><IsLatest>true</IsLatest></Version>\
             </ListVersionsResult>"
        )),
    ]);
    let one_shot = sender_for(&stub);

    let objects = one_shot.list_objects_page(1).await;
    assert_eq!(objects.issued, 1);
    let objects = objects.result.unwrap();
    assert_eq!(
        (objects.contents, objects.key_count, objects.truncated),
        (1, Some(1), true)
    );

    let uploads = one_shot.list_uploads_page(1).await;
    assert_eq!(uploads.issued, 1);
    let uploads = uploads.result.unwrap();
    assert_eq!((uploads.uploads, uploads.truncated), (1, false));

    let versions = one_shot.list_versions_page(Some("k"), Some(1)).await;
    assert_eq!(versions.issued, 1);
    let versions = versions.result.unwrap();
    assert_eq!(versions.versions.len(), 2);
    assert_eq!(versions.versions_of("k").count(), 1);

    let seen = stub.requests();
    assert_eq!(seen.len(), 3);
    assert!(
        seen.iter()
            .all(|request| request.method == "GET" && request.path() == "/bucket")
    );
    assert_eq!(seen[0].query_params(), ["list-type=2", "max-keys=1"]);
    assert_eq!(seen[1].query_params(), ["max-uploads=1", "uploads"]);
    assert_eq!(
        seen[2].query_params(),
        ["max-keys=1", "prefix=k", "versions"]
    );
}

#[tokio::test]
async fn a_garbage_200_body_is_a_protocol_error_after_one_request() {
    let stub = Stub::start(vec![Reply::ok("this is not xml")]);

    let call = sender_for(&stub).list_objects_page(1).await;

    assert_eq!(call.issued, 1, "the request was answered, so it was sent");
    let outcome = call.outcome();
    let error = call.result.expect_err("unreadable");
    assert!(
        matches!(error, AwsCallError::Transport(TransportError::Protocol(_))),
        "{error:?}"
    );
    assert_eq!(outcome, ProviderAttemptOutcome::Ambiguous);
}

// ---------------------------------------------------------------------------------------------
// (i) DeleteObject
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn delete_of_a_version_encodes_the_version_id() {
    let stub = Stub::start(vec![Reply::status(204, "")]);

    let call = sender_for(&stub).delete_object("k", Some("v 1")).await;

    assert_eq!(call.issued, 1);
    call.result.expect("204 is a success");
    let seen = stub.requests();
    assert_eq!(seen[0].method, "DELETE");
    assert_eq!(seen[0].target, "/bucket/k?versionId=v%201");
}

#[tokio::test]
async fn delete_without_a_version_has_no_query() {
    let stub = Stub::start(vec![Reply::status(204, "")]);

    let call = sender_for(&stub).delete_object("k", None).await;

    assert_eq!(call.issued, 1);
    assert_eq!(stub.requests()[0].target, "/bucket/k");
}

// ---------------------------------------------------------------------------------------------
// (j) A skewed clock is reported, not re-signed
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_clock_skew_answer_is_reported_and_not_resent() {
    let stub = Stub::start(vec![
        Reply::status(
            403,
            "<Error><Code>RequestTimeTooSkewed</Code><Message>skew</Message></Error>",
        )
        .with_header("date", "Wed, 01 Jan 2020 00:00:00 GMT"),
    ]);

    let call = sender_for(&stub)
        .put_object_if_absent("k", Bytes::from_static(b"x"), &ObjectMetadata::new())
        .await;

    assert_eq!(call.issued, 1);
    let outcome = call.outcome();
    let error = call.result.expect_err("403 is a failure");
    assert_eq!(service_status(&error), 403);
    assert_eq!(outcome, ProviderAttemptOutcome::Decisive);
    assert_eq!(error.code(), Some("RequestTimeTooSkewed"));
    assert_eq!(stub.settled_count().await, 1, "no re-sign, no second PUT");
}

#[tokio::test]
async fn an_expired_token_answer_is_reported_and_not_resent() {
    let stub = Stub::start(vec![Reply::status(
        400,
        "<Error><Code>ExpiredToken</Code><Message>old</Message></Error>",
    )]);

    // GET, not HEAD: a HEAD answer carries no body, so it would carry no code.
    let call = sender_for(&stub).get_object("k").await;

    assert_eq!(call.issued, 1);
    assert_eq!(call.result.expect_err("400").code(), Some("ExpiredToken"));
    assert_eq!(stub.settled_count().await, 1);
}

// ---------------------------------------------------------------------------------------------
// Optional live tier
// ---------------------------------------------------------------------------------------------

/// A real conditional PUT, twice, against a disposable S3-compatible store. The first creates the
/// object; the second must be refused with `PreconditionFailed`.
///
/// Needs `LORE_TEST_S3_ENDPOINT`, `LORE_TEST_S3_BUCKET`, `LORE_TEST_S3_ACCESS_KEY` and
/// `LORE_TEST_S3_SECRET_KEY`. Run with `-- --ignored`.
#[tokio::test]
#[ignore = "needs a live S3-compatible store: LORE_TEST_S3_ENDPOINT / LORE_TEST_S3_BUCKET"]
async fn live_conditional_put_twice_is_created_then_precondition_failed() {
    let var = |name: &str| std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"));
    let endpoint = Url::parse(&var("LORE_TEST_S3_ENDPOINT")).unwrap();
    let one_shot = OneShotS3::new(
        HttpClient::new(&HttpClientSettings::default()).unwrap(),
        Arc::new(CachedCredentials::new(Arc::new(StaticProvider::new(
            Credentials::new(
                var("LORE_TEST_S3_ACCESS_KEY"),
                var("LORE_TEST_S3_SECRET_KEY"),
                None,
                None,
            ),
        )))),
        Arc::from(
            std::env::var("LORE_TEST_S3_REGION")
                .unwrap_or_else(|_| "us-east-1".to_owned())
                .as_str(),
        ),
        endpoint,
        Duration::from_secs(10),
        var("LORE_TEST_S3_BUCKET"),
        true,
    );
    let key = format!("one-shot-live/{}", uuid::Uuid::new_v4());
    let body = Bytes::from_static(b"live conditional put");
    let metadata = metadata_of(&[("lore-fragment", "8:20:20")]);

    let first = one_shot
        .put_object_if_absent(&key, body.clone(), &metadata)
        .await;
    assert_eq!(first.issued, 1);
    first
        .result
        .expect("the first conditional PUT creates the object");

    let second = one_shot.put_object_if_absent(&key, body, &metadata).await;
    assert_eq!(second.issued, 1);
    assert!(is_precondition_failed(
        &second.result.expect_err("the second must be refused")
    ));

    let cleanup = one_shot.delete_object(&key, None).await;
    cleanup.result.expect("cleanup");
}
