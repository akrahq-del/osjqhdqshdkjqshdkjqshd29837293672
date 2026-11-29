#![allow(dead_code, unused_imports)]

//! Client HTTP unique — pool, timeouts, rate limit, circuit breaker

use crate::config::*;
use crate::errors::{FetchError, ErrorKind};
use crate::types::Host;
use bytes::Bytes;
use reqwest::{Client, Response};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio::time::timeout;

pub struct FetchClient {
    client: Client,
    semaphore: Arc<Semaphore>,
}

impl FetchClient {
    pub fn new(concurrency: usize) -> Result<Self, FetchError> {
        use reqwest::header::{HeaderMap, HeaderValue, ACCEPT, ACCEPT_LANGUAGE, ACCEPT_ENCODING};
        
        let mut default_headers = HeaderMap::new();
        default_headers.insert(ACCEPT, HeaderValue::from_static("text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"));
        default_headers.insert(ACCEPT_LANGUAGE, HeaderValue::from_static("en-US,en;q=0.9"));
        default_headers.insert(ACCEPT_ENCODING, HeaderValue::from_static("gzip, deflate, br, zstd"));
        
        let client = Client::builder()
            .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
            .default_headers(default_headers)
            .redirect(reqwest::redirect::Policy::limited(3))
            .timeout(fetch_timeout_total())
            .connect_timeout(fetch_timeout_connect())
            .pool_max_idle_per_host(POOL_MAX_IDLE_PER_HOST)
            .pool_idle_timeout(Duration::from_secs(POOL_IDLE_TIMEOUT_S))
            .tcp_nodelay(true)
            .http2_keep_alive_interval(Duration::from_secs(H2_KEEPALIVE_INTERVAL_S))
            .http2_keep_alive_timeout(Duration::from_secs(H2_KEEPALIVE_PING_S))
            .http2_initial_connection_window_size(H2_WINDOW_SIZE)
            .brotli(true)
            .gzip(true)
            .deflate(true)
            .zstd(true)
            .build()
            .map_err(|e| FetchError::HttpError(e.to_string()))?;
        
        Ok(Self {
            client,
            semaphore: Arc::new(Semaphore::new(concurrency)),
        })
    }

    pub async fn fetch(&self, url: &str) -> Result<FetchResponse, FetchError> {
        let _permit = self.semaphore.acquire().await
            .map_err(|_| FetchError::HttpError("semaphore closed".into()))?;
        
        let response = timeout(
            fetch_timeout_total(),
            self.client.get(url).send()
        ).await
            .map_err(|_| FetchError::ConnectTimeout)?
            .map_err(|e| classify_reqwest_error(e))?;
        
        let status = response.status();
        let status_code = status.as_u16();
        
        if status_code == 403 {
            return Err(FetchError::Forbidden);
        } else if status_code == 404 {
            return Err(FetchError::NotFound);
        } else if status_code == 429 {
            return Err(FetchError::RateLimited);
        } else if (500..=599).contains(&status_code) {
            return Err(FetchError::ServerError(status_code));
        }
        
        let content_length = response.content_length();
        let headers = response.headers().clone();
        
        if let Some(len) = content_length {
            if len > BODY_MAX_HTML_BYTES as u64 {
                return Err(FetchError::BodyTooLarge);
            }
        }
        
        let body_bytes = timeout(
            fetch_timeout_body(),
            response.bytes()
        ).await
            .map_err(|_| FetchError::ReadTimeout)?
            .map_err(|e| FetchError::HttpError(e.to_string()))?;
        
        if body_bytes.len() > BODY_MAX_HTML_BYTES {
            return Err(FetchError::BodyTooLarge);
        }
        
        Ok(FetchResponse {
            status: status_code,
            headers,
            body: body_bytes,
            content_length,
        })
    }
}

impl Clone for FetchClient {
    fn clone(&self) -> Self {
        Self {
            client: self.client.clone(),
            semaphore: Arc::clone(&self.semaphore),
        }
    }
}

pub struct FetchResponse {
    pub status: u16,
    pub headers: reqwest::header::HeaderMap,
    pub body: Bytes,
    pub content_length: Option<u64>,
}

impl FetchResponse {
    pub fn text(&self) -> Result<String, FetchError> {
        String::from_utf8(self.body.to_vec())
            .map_err(|_| FetchError::InvalidResponse)
    }
    
    pub fn text_lossy(&self) -> String {
        String::from_utf8_lossy(&self.body).to_string()
    }

    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }

    pub fn is_client_error(&self) -> bool {
        (400..500).contains(&self.status)
    }

    pub fn is_server_error(&self) -> bool {
        self.status >= 500
    }
}

fn classify_reqwest_error(err: reqwest::Error) -> FetchError {
    if err.is_timeout() {
        FetchError::ReadTimeout
    } else if err.is_connect() {
        FetchError::ConnectTimeout
    } else if let Some(status) = err.status() {
        let code = status.as_u16();
        match code {
            403 => FetchError::Forbidden,
            404 => FetchError::NotFound,
            429 => FetchError::RateLimited,
            500..=599 => FetchError::ServerError(code),
            _ => FetchError::HttpError(err.to_string()),
        }
    } else {
        FetchError::HttpError(err.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_fetch_client_creation() {
        let client = FetchClient::new(100).unwrap();
        assert!(true);
    }
}
