//! Downloading dependency archives. The network sits behind the `Fetcher` trait so tests can
//! serve synthetic archives without any network access.

use std::time::Duration;

/// Largest response body accepted, after any transfer decoding.
pub const MAX_RESPONSE_BYTES: u64 = 60 * 1024 * 1024;
/// Whole-request timeout.
pub const TIMEOUT: Duration = Duration::from_secs(30);

pub trait Fetcher: Send + Sync {
    /// The body of a successful GET of `url`.
    fn get(&self, url: &str) -> anyhow::Result<Vec<u8>>;
}

/// The real fetcher: ureq over rustls, HTTPS only (also for redirects), 30 s timeout,
/// 60 MB body cap, `User-Agent: prebuild-guard/<version>`.
pub struct HttpFetcher {
    agent: ureq::Agent,
}

impl HttpFetcher {
    pub fn new() -> Self {
        let config = ureq::Agent::config_builder()
            .https_only(true)
            .http_status_as_error(true)
            .timeout_global(Some(TIMEOUT))
            .user_agent(concat!("prebuild-guard/", env!("CARGO_PKG_VERSION")))
            .build();
        Self {
            agent: config.new_agent(),
        }
    }
}

impl Default for HttpFetcher {
    fn default() -> Self {
        Self::new()
    }
}

impl Fetcher for HttpFetcher {
    fn get(&self, url: &str) -> anyhow::Result<Vec<u8>> {
        if !url.starts_with("https://") {
            anyhow::bail!("refusing to fetch {url}: only HTTPS URLs are allowed");
        }
        let mut response = self
            .agent
            .get(url)
            .call()
            .map_err(|e| anyhow::anyhow!("GET {url}: {e}"))?;
        let body = response
            .body_mut()
            .with_config()
            .limit(MAX_RESPONSE_BYTES)
            .read_to_vec()
            .map_err(|e| anyhow::anyhow!("GET {url}: {e}"))?;
        Ok(body)
    }
}
