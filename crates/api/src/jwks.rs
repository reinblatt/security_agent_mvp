//! Periodic OIDC JWKS refresh (§12 identity).
//!
//! The refresh loop in `main` re-fetches the JWKS on a fixed interval. A
//! failed fetch must never evict the current key set — tokens already issued
//! keep verifying until a good fetch lands — so the update is applied
//! atomically and only on success.

use std::future::Future;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use jsonwebtoken::jwk::JwkSet;

/// Apply one refresh attempt to `jwks`.
///
/// `fetch` produces the new key set; on `Err` the existing set is left
/// untouched and the error is returned for logging. On `Ok` the whole set is
/// swapped under the write lock so readers never observe a partial set.
pub async fn refresh_jwks_once<F, Fut>(jwks: &RwLock<JwkSet>, fetch: F) -> Result<(), String>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<JwkSet, String>>,
{
    match fetch().await {
        Ok(updated) => {
            let mut current = jwks
                .write()
                .map_err(|_| "oidc jwks lock poisoned".to_string())?;
            *current = updated;
            Ok(())
        }
        Err(error) => Err(error),
    }
}

/// Spawn the periodic refresh loop used by `main`.
///
/// `fetch` is invoked once per `interval`; failures are logged to stderr and
/// the previous key set is retained.
pub fn spawn_jwks_refresh<F, Fut>(
    jwks: Arc<RwLock<JwkSet>>,
    interval: Duration,
    mut fetch: F,
) -> tokio::task::JoinHandle<()>
where
    F: FnMut() -> Fut + Send + 'static,
    Fut: Future<Output = Result<JwkSet, String>> + Send,
{
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(interval).await;
            if let Err(error) = refresh_jwks_once(jwks.as_ref(), &mut fetch).await {
                eprintln!("refresh oidc jwks: {error}");
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn jwks(json: &str) -> JwkSet {
        serde_json::from_str(json).unwrap()
    }

    const EMPTY: &str = r#"{"keys":[]}"#;
    const ONE_KEY: &str = r#"{"keys":[{"kty":"oct","k":"c2VjcmV0","kid":"k1","alg":"HS256"}]}"#;

    #[tokio::test]
    async fn failed_refresh_retains_existing_key_set() {
        let set = RwLock::new(jwks(ONE_KEY));
        let result =
            refresh_jwks_once(&set, || async { Err("jwks endpoint down".to_string()) }).await;
        assert!(result.is_err());
        assert_eq!(set.read().unwrap().keys.len(), 1);
    }

    #[tokio::test]
    async fn successful_refresh_replaces_key_set() {
        let set = RwLock::new(jwks(EMPTY));
        let result = refresh_jwks_once(&set, || async { Ok(jwks(ONE_KEY)) }).await;
        assert!(result.is_ok());
        assert_eq!(set.read().unwrap().keys.len(), 1);
    }

    #[tokio::test]
    async fn failed_then_successful_refresh_recovers() {
        let set = RwLock::new(jwks(ONE_KEY));
        let _ = refresh_jwks_once(&set, || async { Err("boom".to_string()) }).await;
        assert_eq!(set.read().unwrap().keys.len(), 1);
        let _ = refresh_jwks_once(&set, || async { Ok(jwks(EMPTY)) }).await;
        assert!(set.read().unwrap().keys.is_empty());
    }

    #[tokio::test]
    async fn successful_refresh_reports_poisoned_lock() {
        let set = RwLock::new(jwks(ONE_KEY));
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = set.write().unwrap();
            panic!("poison lock");
        }));

        let result = refresh_jwks_once(&set, || async { Ok(jwks(EMPTY)) }).await;
        assert_eq!(result, Err("oidc jwks lock poisoned".to_string()));
    }
}
