//! Amazon S3 and S3-compatible artifact uploader using pure-Rust AWS Signature
//! Version 4 (`ring` SHA-256 / HMAC-SHA256) and `reqwest`.

use std::fmt;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use ring::{digest, hmac};
use tokio::fs;
use url::Url;

use crate::{CloudUploadError, Result, optional_var, required_var, shared_http_client};

const DEFAULT_S3_REGION: &str = "us-east-1";
const S3_SERVICE: &str = "s3";
const SIGV4_ALGORITHM: &str = "AWS4-HMAC-SHA256";
const SIGV4_REQUEST_TYPE: &str = "aws4_request";

/// Amazon S3 / S3-compatible artifact uploader (`SB_S3_BUCKET`, `AWS_ACCESS_KEY_ID`,
/// `AWS_SECRET_ACCESS_KEY`, optional `SB_S3_REGION`/`AWS_REGION`, optional
/// `AWS_ENDPOINT_URL`, optional `AWS_SESSION_TOKEN`).
///
/// `Debug` exposes only `bucket`, `region`, and `endpoint` — never credentials.
#[non_exhaustive]
pub struct S3Uploader {
    bucket: String,
    region: String,
    access_key: String,
    secret_key: String,
    session_token: Option<String>,
    endpoint: Option<Url>,
}

impl fmt::Debug for S3Uploader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3Uploader")
            .field("bucket", &self.bucket)
            .field("region", &self.region)
            .field("endpoint", &self.endpoint.as_ref().map(Url::as_str))
            .finish_non_exhaustive()
    }
}

impl S3Uploader {
    /// Builds an [`S3Uploader`] from process environment variables:
    /// `SB_S3_BUCKET`, `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, optional
    /// `SB_S3_REGION` / `AWS_REGION` (default `us-east-1`), optional
    /// `AWS_ENDPOINT_URL`, and optional `AWS_SESSION_TOKEN`.
    ///
    /// # Errors
    ///
    /// Returns [`CloudUploadError::MissingEnv`] when the bucket or credentials
    /// are missing/blank, or [`CloudUploadError::InvalidTarget`] /
    /// [`CloudUploadError::InvalidTargetUrl`] when `AWS_ENDPOINT_URL` or the
    /// bucket/region is invalid.
    pub fn from_env() -> Result<Self> {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    /// Builds an [`S3Uploader`] using a custom environment lookup closure.
    ///
    /// # Errors
    ///
    /// As [`from_env`](Self::from_env).
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Self> {
        let bucket = required_var(&lookup, "SB_S3_BUCKET")?;
        if bucket.contains('/') || bucket.chars().any(char::is_whitespace) {
            return Err(CloudUploadError::InvalidTarget(
                "S3 bucket name must not contain `/` or whitespace".to_owned(),
            ));
        }
        let region = optional_var(&lookup, "SB_S3_REGION")
            .or_else(|| optional_var(&lookup, "AWS_REGION"))
            .unwrap_or_else(|| DEFAULT_S3_REGION.to_owned());
        if region.chars().any(char::is_whitespace) {
            return Err(CloudUploadError::InvalidTarget(
                "S3 region must not contain whitespace".to_owned(),
            ));
        }
        let access_key = required_var(&lookup, "AWS_ACCESS_KEY_ID")?;
        let secret_key = required_var(&lookup, "AWS_SECRET_ACCESS_KEY")?;
        let session_token = optional_var(&lookup, "AWS_SESSION_TOKEN");
        let endpoint = match optional_var(&lookup, "AWS_ENDPOINT_URL") {
            Some(raw) => {
                let parsed =
                    Url::parse(&raw).map_err(|source| CloudUploadError::InvalidTargetUrl {
                        context: "invalid S3 endpoint URL",
                        source,
                    })?;
                if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
                    return Err(CloudUploadError::InvalidTarget(
                        "S3 endpoint URL must use http or https with a host".to_owned(),
                    ));
                }
                Some(parsed)
            }
            None => None,
        };
        Ok(Self {
            bucket,
            region,
            access_key,
            secret_key,
            session_token,
            endpoint,
        })
    }

    /// Configured S3 bucket name.
    #[must_use]
    pub fn bucket(&self) -> &str {
        &self.bucket
    }

    /// Configured AWS region name.
    #[must_use]
    pub fn region(&self) -> &str {
        &self.region
    }

    /// Optional custom S3-compatible endpoint URL.
    #[must_use]
    pub fn endpoint(&self) -> Option<&str> {
        self.endpoint.as_ref().map(Url::as_str)
    }

    /// Uploads the local file at `path` to S3 under object `key`.
    ///
    /// Uses path-style addressing (`<endpoint>/<bucket>/<key>`) when
    /// `AWS_ENDPOINT_URL` is configured (standard for MinIO/LocalStack/R2) and
    /// virtual-hosted-style addressing
    /// (`https://<bucket>.s3.<region>.amazonaws.com/<key>`) otherwise.
    ///
    /// # Errors
    ///
    /// Returns [`CloudUploadError::Io`], [`CloudUploadError::InvalidTarget`],
    /// [`CloudUploadError::InvalidTargetUrl`], [`CloudUploadError::Request`],
    /// [`CloudUploadError::ClientInit`], or [`CloudUploadError::Upload`] on failure.
    pub async fn upload(&self, path: impl AsRef<Path>, key: &str) -> Result<()> {
        let bytes = fs::read(path.as_ref()).await?;
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        self.upload_bytes_at(key, bytes, now_secs).await
    }

    pub(crate) async fn upload_bytes_at(
        &self,
        key: &str,
        bytes: Vec<u8>,
        epoch_secs: u64,
    ) -> Result<()> {
        let target = self.build_request_url(key)?;
        let signed = self.sign_put(&target, &bytes, epoch_secs)?;

        let client = shared_http_client()?;
        let mut req = client
            .put(target.as_str())
            .header("Content-Type", "application/octet-stream")
            .header("x-amz-content-sha256", signed.payload_hash)
            .header("x-amz-date", signed.amz_date)
            .header("Authorization", signed.authorization);
        if let Some(token) = &self.session_token {
            req = req.header("x-amz-security-token", token.as_str());
        }
        let response = req.body(bytes).send().await?;

        let status = response.status();
        if status.is_success() {
            Ok(())
        } else {
            let body = response.text().await.unwrap_or_default();
            Err(CloudUploadError::Upload {
                status: status.as_u16(),
                body,
            })
        }
    }

    fn build_request_url(&self, key: &str) -> Result<Url> {
        let trimmed_key = key.trim_start_matches('/');
        if trimmed_key.is_empty() {
            return Err(CloudUploadError::InvalidTarget(
                "S3 object key must not be empty".to_owned(),
            ));
        }
        let encoded_key = encode_uri_path(trimmed_key);
        if let Some(endpoint) = &self.endpoint {
            let mut url = endpoint.clone();
            let base_path = url.path().trim_end_matches('/');
            let encoded_bucket = encode_uri_segment(&self.bucket);
            let full_path = if base_path.is_empty() {
                format!("/{encoded_bucket}/{encoded_key}")
            } else {
                format!("{base_path}/{encoded_bucket}/{encoded_key}")
            };
            url.set_path(&full_path);
            url.set_query(None);
            url.set_fragment(None);
            Ok(url)
        } else {
            let raw = format!(
                "https://{}.s3.{}.amazonaws.com/{encoded_key}",
                self.bucket, self.region
            );
            Url::parse(&raw).map_err(|source| CloudUploadError::InvalidTargetUrl {
                context: "invalid S3 object URL",
                source,
            })
        }
    }

    pub(crate) fn sign_put(
        &self,
        url: &Url,
        payload: &[u8],
        epoch_secs: u64,
    ) -> Result<SigV4Headers> {
        let host = host_header(url)?;
        let (date_stamp, amz_date) = format_amz_timestamps(epoch_secs);
        let payload_hash = sha256_hex(payload);

        let mut canonical_headers =
            format!("host:{host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n");
        let signed_headers = if let Some(token) = &self.session_token {
            canonical_headers.push_str("x-amz-security-token:");
            canonical_headers.push_str(token.trim());
            canonical_headers.push('\n');
            "host;x-amz-content-sha256;x-amz-date;x-amz-security-token"
        } else {
            "host;x-amz-content-sha256;x-amz-date"
        };

        let canonical_request = format!(
            "PUT\n{}\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}",
            url.path()
        );
        let credential_scope = format!(
            "{date_stamp}/{}/{S3_SERVICE}/{SIGV4_REQUEST_TYPE}",
            self.region
        );
        let string_to_sign = format!(
            "{SIGV4_ALGORITHM}\n{amz_date}\n{credential_scope}\n{}",
            sha256_hex(canonical_request.as_bytes())
        );

        let signing_key = derive_signing_key(&self.secret_key, &date_stamp, &self.region);
        let signature = hex_lower(hmac::sign(&signing_key, string_to_sign.as_bytes()).as_ref());
        let authorization = format!(
            "{SIGV4_ALGORITHM} Credential={}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}",
            self.access_key
        );

        Ok(SigV4Headers {
            amz_date,
            payload_hash,
            authorization,
        })
    }
}

pub(crate) struct SigV4Headers {
    pub(crate) amz_date: String,
    pub(crate) payload_hash: String,
    pub(crate) authorization: String,
}

fn host_header(url: &Url) -> Result<String> {
    let host = url
        .host_str()
        .ok_or_else(|| CloudUploadError::InvalidTarget("S3 URL has no host".to_owned()))?;
    match url.port() {
        Some(port) => Ok(format!("{host}:{port}")),
        None => Ok(host.to_owned()),
    }
}

fn derive_signing_key(secret_key: &str, date_stamp: &str, region: &str) -> hmac::Key {
    let k_secret = format!("AWS4{secret_key}");
    let k_date = hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(k_date.as_ref(), region.as_bytes());
    let k_service = hmac_sha256(k_region.as_ref(), S3_SERVICE.as_bytes());
    let k_signing = hmac_sha256(k_service.as_ref(), SIGV4_REQUEST_TYPE.as_bytes());
    hmac::Key::new(hmac::HMAC_SHA256, k_signing.as_ref())
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> hmac::Tag {
    let signing_key = hmac::Key::new(hmac::HMAC_SHA256, key);
    hmac::sign(&signing_key, data)
}

fn sha256_hex(data: &[u8]) -> String {
    let digest = digest::digest(&digest::SHA256, data);
    hex_lower(digest.as_ref())
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

fn encode_uri_path(path: &str) -> String {
    path.split('/')
        .map(encode_uri_segment)
        .collect::<Vec<_>>()
        .join("/")
}

fn encode_uri_segment(segment: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(segment.len());
    for &b in segment.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(b >> 4)]));
            out.push(char::from(HEX[usize::from(b & 0x0f)]));
        }
    }
    out
}

/// Converts Unix epoch seconds into `(YYYYMMDD, YYYYMMDDTHHMMSSZ)` in UTC using
/// Howard Hinnant's civil-from-days algorithm (zero external date crates).
fn format_amz_timestamps(epoch_secs: u64) -> (String, String) {
    const SECS_PER_DAY: u64 = 86_400;
    const SECS_PER_HOUR: u64 = 3_600;
    const SECS_PER_MIN: u64 = 60;

    let days = i64::try_from(epoch_secs / SECS_PER_DAY).unwrap_or(0);
    let rem = epoch_secs % SECS_PER_DAY;
    let hour = rem / SECS_PER_HOUR;
    let minute = (rem % SECS_PER_HOUR) / SECS_PER_MIN;
    let second = rem % SECS_PER_MIN;

    let (year, month, day) = civil_from_days(days);
    let date_stamp = format!("{year:04}{month:02}{day:02}");
    let amz_date = format!("{date_stamp}T{hour:02}{minute:02}{second:02}Z");
    (date_stamp, amz_date)
}

fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    let month = u32::try_from(m).unwrap_or(1);
    let day = u32::try_from(d).unwrap_or(1);
    (year, month, day)
}
