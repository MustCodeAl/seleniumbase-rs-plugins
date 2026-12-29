//! Google Cloud Storage and Azure Blob Storage artifact uploaders.

use std::fmt;
use std::path::Path;

use tokio::fs;
use url::Url;

use crate::{CloudUploadError, Result, required_var, shared_http_client};

/// Google Cloud Storage artifact uploader (`SB_GCS_BUCKET`, `GCS_ACCESS_TOKEN`).
#[non_exhaustive]
pub struct GcsUploader {
    bucket: String,
    token: String,
}

impl fmt::Debug for GcsUploader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GcsUploader")
            .field("bucket", &self.bucket)
            .finish_non_exhaustive()
    }
}

impl GcsUploader {
    /// Builds a [`GcsUploader`] from `SB_GCS_BUCKET` and `GCS_ACCESS_TOKEN`.
    ///
    /// # Errors
    ///
    /// Returns [`CloudUploadError::MissingEnv`] when either variable is unset or blank.
    pub fn from_env() -> Result<Self> {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    /// Builds a [`GcsUploader`] using a custom environment lookup closure.
    ///
    /// # Errors
    ///
    /// Returns [`CloudUploadError::MissingEnv`] when either variable is unset or blank.
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Self> {
        let bucket = required_var(&lookup, "SB_GCS_BUCKET")?;
        let token = required_var(&lookup, "GCS_ACCESS_TOKEN")?;
        Ok(Self { bucket, token })
    }

    /// Configured GCS bucket name.
    #[must_use]
    pub fn bucket(&self) -> &str {
        &self.bucket
    }

    /// Uploads the local file at `path` as `object_name` to the configured GCS bucket.
    ///
    /// # Errors
    ///
    /// Returns [`CloudUploadError::Io`], [`CloudUploadError::Request`], or
    /// [`CloudUploadError::Upload`] on failure.
    pub async fn upload(&self, path: impl AsRef<Path>, object_name: &str) -> Result<()> {
        let bytes = fs::read(path.as_ref()).await?;
        let url = Url::parse_with_params(
            &format!(
                "https://storage.googleapis.com/upload/storage/v1/b/{}/o",
                self.bucket
            ),
            &[("uploadType", "media"), ("name", object_name)],
        )
        .map_err(|source| CloudUploadError::InvalidTargetUrl {
            context: "invalid GCS URL",
            source,
        })?;

        let client = shared_http_client()?;
        let response = client
            .post(url.as_str())
            .header("Authorization", format!("Bearer {}", self.token))
            .header("Content-Type", "application/octet-stream")
            .body(bytes)
            .send()
            .await?;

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
}

/// Azure Blob Storage SAS artifact uploader (`AZURE_BLOB_URL`).
#[non_exhaustive]
pub struct AzureBlobUploader {
    sas_url: String,
    blob_name: String,
}

impl fmt::Debug for AzureBlobUploader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AzureBlobUploader")
            .field("blob_name", &self.blob_name)
            .finish_non_exhaustive()
    }
}

impl AzureBlobUploader {
    /// Builds an [`AzureBlobUploader`] from `AZURE_BLOB_URL`.
    ///
    /// # Errors
    ///
    /// Returns [`CloudUploadError::MissingEnv`] or [`CloudUploadError::InvalidTarget`].
    pub fn from_env() -> Result<Self> {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    /// Builds an [`AzureBlobUploader`] using a custom environment lookup closure.
    ///
    /// # Errors
    ///
    /// Returns [`CloudUploadError::MissingEnv`] or [`CloudUploadError::InvalidTarget`].
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Self> {
        let sas_url = required_var(&lookup, "AZURE_BLOB_URL")?;
        let parsed = Url::parse(&sas_url).map_err(|source| CloudUploadError::InvalidTargetUrl {
            context: "invalid blob URL",
            source,
        })?;
        let host = parsed
            .host_str()
            .filter(|h| !h.is_empty())
            .ok_or_else(|| CloudUploadError::InvalidTarget("blob URL has no host".to_owned()))?;
        let _account = host
            .split('.')
            .next()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| CloudUploadError::InvalidTarget("blob URL has no account".to_owned()))?;
        let mut segments = parsed.path().trim_start_matches('/').splitn(2, '/');
        let _container = segments.next().filter(|s| !s.is_empty()).ok_or_else(|| {
            CloudUploadError::InvalidTarget("blob URL has no container".to_owned())
        })?;
        let blob_name = segments
            .next()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| CloudUploadError::InvalidTarget("blob URL has no blob name".to_owned()))?
            .to_owned();
        if parsed.query().is_none_or(str::is_empty) {
            return Err(CloudUploadError::InvalidTarget(
                "blob URL must include a SAS query string".to_owned(),
            ));
        }

        Ok(Self { sas_url, blob_name })
    }

    /// Target blob path extracted from `AZURE_BLOB_URL`.
    #[must_use]
    pub fn blob_name(&self) -> &str {
        &self.blob_name
    }

    /// Uploads the local file at `path` to the configured Azure Blob SAS URL.
    ///
    /// # Errors
    ///
    /// Returns [`CloudUploadError::Io`], [`CloudUploadError::Request`], or
    /// [`CloudUploadError::Upload`] on failure.
    pub async fn upload(&self, path: impl AsRef<Path>) -> Result<()> {
        let bytes = fs::read(path.as_ref()).await?;
        let client = shared_http_client()?;
        let response = client
            .put(&self.sas_url)
            .header("x-ms-blob-type", "BlockBlob")
            .header("Content-Type", "application/octet-stream")
            .body(bytes)
            .send()
            .await?;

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
}
