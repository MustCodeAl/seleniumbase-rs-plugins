//! Unit tests for GCS, Azure Blob Storage, and S3 uploaders and [`CloudLoggingPlugin`].

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use url::Url;

use super::*;

#[test]
fn uploader_validation_debug_and_plugin_config_work() {
    let gcs = GcsUploader::from_lookup(|k| match k {
        "SB_GCS_BUCKET" => Some("my-bucket".to_owned()),
        "GCS_ACCESS_TOKEN" => Some("secret-tok".to_owned()),
        _ => None,
    })
    .expect("gcs uploader");
    assert_eq!(gcs.bucket(), "my-bucket");
    let dbg = format!("{gcs:?}");
    assert!(dbg.contains("my-bucket") && !dbg.contains("secret-tok"));

    assert!(matches!(
        GcsUploader::from_lookup(|_| Some("  ".to_owned())),
        Err(CloudUploadError::MissingEnv("SB_GCS_BUCKET"))
    ));

    assert!(
        matches!(
            AzureBlobUploader::from_lookup(|_| Some("not-a-url".to_owned())),
            Err(CloudUploadError::InvalidTargetUrl { .. })
        ),
        "expected InvalidTargetUrl for not-a-url"
    );
    for bad in [
        "https://acct.blob.core.windows.net/",
        "https://acct.blob.core.windows.net/container-only",
        "https://acct.blob.core.windows.net/container/blob.bin",
    ] {
        assert!(
            matches!(
                AzureBlobUploader::from_lookup(|_| Some(bad.to_owned())),
                Err(CloudUploadError::InvalidTarget(_))
            ),
            "expected InvalidTarget for {bad}"
        );
    }

    let az = AzureBlobUploader::from_lookup(|_| {
        Some("https://acct.blob.core.windows.net/logs/run.zip?sv=2024".to_owned())
    })
    .expect("azure uploader");
    assert_eq!(az.blob_name(), "run.zip");
    let az_dbg = format!("{az:?}");
    assert!(az_dbg.contains("run.zip") && !az_dbg.contains("sv=2024"));

    let plugin = CloudLoggingPlugin::configure(&json!({
        "provider": "azure",
        "object_name": "out.bin"
    }))
    .expect("configure");
    assert_eq!(plugin.name(), NAME);
    assert_eq!(plugin.config().provider, CloudProvider::Azure);
    assert_eq!(plugin.requirements(), Requirements::empty());
    assert_eq!(plugin.metadata().category, Some(Category::Core));
    assert!(plugin.task().is_some());

    let s3_plugin = CloudLoggingPlugin::configure(&json!({
        "provider": "s3",
        "object_name": "logs/run.zip"
    }))
    .expect("configure s3");
    assert_eq!(s3_plugin.config().provider, CloudProvider::S3);
}

#[test]
fn s3_uploader_validates_env_redacts_debug_and_computes_sigv4() {
    assert!(matches!(
        S3Uploader::from_lookup(|_| None),
        Err(CloudUploadError::MissingEnv("SB_S3_BUCKET"))
    ));
    assert!(matches!(
        S3Uploader::from_lookup(|k| match k {
            "SB_S3_BUCKET" => Some("bad/bucket".to_owned()),
            "AWS_ACCESS_KEY_ID" => Some("AKIA".to_owned()),
            "AWS_SECRET_ACCESS_KEY" => Some("SECRET".to_owned()),
            _ => None,
        }),
        Err(CloudUploadError::InvalidTarget(_))
    ));
    assert!(matches!(
        S3Uploader::from_lookup(|k| match k {
            "SB_S3_BUCKET" => Some("artifacts".to_owned()),
            "AWS_ACCESS_KEY_ID" => Some("AKIA".to_owned()),
            "AWS_SECRET_ACCESS_KEY" => Some("SECRET".to_owned()),
            "AWS_ENDPOINT_URL" => Some("ftp://invalid.example".to_owned()),
            _ => None,
        }),
        Err(CloudUploadError::InvalidTarget(_))
    ));

    let s3 = S3Uploader::from_lookup(|k| match k {
        "SB_S3_BUCKET" => Some("my-artifacts".to_owned()),
        "AWS_REGION" => Some("eu-west-1".to_owned()),
        "AWS_ACCESS_KEY_ID" => Some("AKIAIOSFODNN7EXAMPLE".to_owned()),
        "AWS_SECRET_ACCESS_KEY" => Some("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_owned()),
        "AWS_SESSION_TOKEN" => Some("tok-secret-123".to_owned()),
        _ => None,
    })
    .expect("valid s3 uploader");
    assert_eq!(s3.bucket(), "my-artifacts");
    assert_eq!(s3.region(), "eu-west-1");
    assert_eq!(s3.endpoint(), None);

    let dbg = format!("{s3:?}");
    assert!(dbg.contains("my-artifacts"), "debug shows bucket");
    assert!(dbg.contains("eu-west-1"), "debug shows region");
    assert!(
        !dbg.contains("AKIAIOSFODNN7EXAMPLE"),
        "debug redacts key id"
    );
    assert!(
        !dbg.contains("wJalrXUtnFEMI"),
        "debug redacts secret access key"
    );
    assert!(
        !dbg.contains("tok-secret-123"),
        "debug redacts session token"
    );

    let url = Url::parse("https://my-artifacts.s3.eu-west-1.amazonaws.com/dir/shot.png")
        .expect("valid url");
    // 2024-05-01T12:34:56Z = 1714566896
    let signed = s3
        .sign_put(&url, b"hello-s3", 1_714_566_896)
        .expect("sign_put");
    assert_eq!(signed.amz_date, "20240501T123456Z");
    assert!(
        signed.authorization.starts_with(
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20240501/eu-west-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-amz-security-token, Signature="
        ),
        "unexpected auth header: {}",
        signed.authorization
    );
    let sig_hex = signed
        .authorization
        .rsplit_once("Signature=")
        .map(|(_, sig)| sig)
        .expect("signature suffix");
    assert_eq!(sig_hex.len(), 64, "SHA-256 HMAC hex is 64 chars");
    assert!(
        sig_hex.bytes().all(|b| b.is_ascii_hexdigit()),
        "signature must be hex"
    );
}

#[tokio::test]
async fn azure_upload_succeeds_and_reports_http_failure_against_loopback() {
    async fn serve_once(status_line: &'static str, body: &'static str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                sock.write_all(resp.as_bytes())
                    .await
                    .expect("write mock response");
            }
        });
        format!("http://{addr}/logs/test.bin?sig=abc")
    }

    let dir = tempfile::tempdir().expect("temp dir");
    let file = dir.path().join("artifact.bin");
    std::fs::write(&file, b"artifact-bytes").expect("write temp file");

    let ok_url = serve_once("201 Created", "ok").await;
    let ok_uploader = AzureBlobUploader::from_lookup(|_| Some(ok_url.clone())).expect("ok");
    ok_uploader.upload(&file).await.expect("201 upload");

    let err_url = serve_once("403 Forbidden", "denied").await;
    let err_uploader = AzureBlobUploader::from_lookup(|_| Some(err_url.clone())).expect("err");
    let err = err_uploader.upload(&file).await.expect_err("403 must fail");
    assert!(matches!(err, CloudUploadError::Upload { status: 403, .. }));

    let plugin = CloudLoggingPlugin::default();
    plugin.on_close().await.expect("noop on_close");
}

#[tokio::test]
async fn s3_upload_sends_sigv4_put_and_reports_http_failure_against_loopback() {
    async fn serve_capture(
        status_line: &'static str,
        body: &'static str,
    ) -> (String, tokio::sync::oneshot::Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let _ = tx.send(String::from_utf8_lossy(&buf[..n]).into_owned());
                let resp = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                sock.write_all(resp.as_bytes())
                    .await
                    .expect("write mock S3 response");
            }
        });
        (format!("http://{addr}"), rx)
    }

    let dir = tempfile::tempdir().expect("temp dir");
    let file = dir.path().join("trace.log");
    std::fs::write(&file, b"s3-artifact-payload").expect("write temp file");

    let (ok_endpoint, captured_rx) = serve_capture("200 OK", "").await;
    let ok_uploader = S3Uploader::from_lookup(|k| match k {
        "SB_S3_BUCKET" => Some("ci-logs".to_owned()),
        "SB_S3_REGION" => Some("us-west-2".to_owned()),
        "AWS_ACCESS_KEY_ID" => Some("TESTKEY".to_owned()),
        "AWS_SECRET_ACCESS_KEY" => Some("TESTSECRET".to_owned()),
        "AWS_ENDPOINT_URL" => Some(ok_endpoint.clone()),
        _ => None,
    })
    .expect("s3 uploader");
    ok_uploader
        .upload(&file, "runs/42/trace.log")
        .await
        .expect("200 s3 upload");

    let raw_req = captured_rx.await.expect("captured request");
    assert!(
        raw_req.starts_with("PUT /ci-logs/runs/42/trace.log HTTP/1.1\r\n"),
        "unexpected request line: {raw_req}"
    );
    let lower = raw_req.to_ascii_lowercase();
    assert!(
        lower.contains("authorization: aws4-hmac-sha256 credential=testkey/"),
        "missing SigV4 authorization header"
    );
    assert!(lower.contains("x-amz-date:"), "missing x-amz-date header");
    assert!(
        lower.contains("x-amz-content-sha256:"),
        "missing x-amz-content-sha256 header"
    );

    let (err_endpoint, _rx) = serve_capture("403 Forbidden", "<Error>AccessDenied</Error>").await;
    let err_uploader = S3Uploader::from_lookup(|k| match k {
        "SB_S3_BUCKET" => Some("ci-logs".to_owned()),
        "AWS_ACCESS_KEY_ID" => Some("TESTKEY".to_owned()),
        "AWS_SECRET_ACCESS_KEY" => Some("TESTSECRET".to_owned()),
        "AWS_ENDPOINT_URL" => Some(err_endpoint.clone()),
        _ => None,
    })
    .expect("s3 err uploader");
    let err = err_uploader
        .upload(&file, "runs/42/trace.log")
        .await
        .expect_err("403 must fail");
    assert!(matches!(err, CloudUploadError::Upload { status: 403, .. }));
}
