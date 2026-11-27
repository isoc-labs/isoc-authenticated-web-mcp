//! Run the HTTP-only service on loopback; public TLS belongs to the dedicated ingress.
use isoc_core::Service;
use isoc_oauth::{Config, Provider, SystemClock};
use isoc_site::Site;
use isoc_store::{ProfileStore, StoreKey};
use std::{
    net::SocketAddr, os::unix::fs::PermissionsExt, path::PathBuf, sync::Arc, time::Duration,
};
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let base = std::env::var("ISOC_BASE_URL")?;
    isoc_net::HttpsOrigin::parse(&base)?;
    let bind: SocketAddr = std::env::var("ISOC_BIND")?.parse()?;
    if !bind.ip().is_loopback() {
        return Err("loopback bind required".into());
    }
    let root = PathBuf::from(std::env::var("ISOC_STATE_DIR")?);
    std::fs::create_dir_all(&root)?;
    if !std::fs::symlink_metadata(&root)?.file_type().is_dir() {
        return Err("private state directory required".into());
    }
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))?;
    let sites: Vec<Site> =
        serde_json::from_slice(&std::fs::read(std::env::var("ISOC_SITES_FILE")?)?)?;
    let clock = Arc::new(SystemClock);
    let mut config = Config::new(&base, &format!("{base}/mcp"));
    if let Ok(extra) = std::env::var("ISOC_EXTRA_CALLBACKS") {
        config.extra_callbacks = serde_json::from_str(&extra)?;
    }
    let provider = Arc::new(Provider::open(
        Some(&root.join("oauth.sqlite")),
        config,
        clock.clone(),
    )?);
    let store = Arc::new(ProfileStore::open(
        &root.join("profiles"),
        StoreKey::load_or_create(&root.join("profile.key"))?,
    )?);
    let core = Arc::new(Service::new(
        provider.clone(),
        store,
        clock.clone(),
        base,
        sites,
    )?);
    core.reap()?;
    let periodic = core.clone();
    let reaper = tokio::spawn(async move {
        let mut timer = tokio::time::interval(Duration::from_secs(5));
        loop {
            timer.tick().await;
            let c = periodic.clone();
            if !matches!(
                tokio::task::spawn_blocking(move || c.reap()).await,
                Ok(Ok(()))
            ) {
                eprintln!("periodic session reconciliation failed");
            }
        }
    });
    let listener = tokio::net::TcpListener::bind(bind).await?;
    println!("ISOC HTTP-only MCP listener ready");
    let result = axum::serve(listener, isoc_server::router(core, provider, clock))
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await;
    reaper.abort();
    result?;
    Ok(())
}
