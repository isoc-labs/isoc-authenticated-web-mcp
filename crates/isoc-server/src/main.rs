//! Run the HTTP-only service on loopback; public TLS belongs to the dedicated ingress.
use isoc_core::Service;
use isoc_oauth::{Config, Provider, SystemClock};
use isoc_site::Site;
use isoc_store::{ProfileStore, StoreKey};
use std::{
    net::SocketAddr,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::PathBuf,
    sync::Arc,
    time::Duration,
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
    // Exclude concurrent writers and offline backups for the lifetime of the server.
    let lock_path = root.join(".state.lock");
    if std::fs::symlink_metadata(&lock_path).is_ok_and(|m| !m.file_type().is_file()) {
        return Err("invalid state lock".into());
    }
    let state_lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(lock_path)?;
    state_lock.try_lock()?;
    let state_lock = Arc::new(state_lock);
    // Optional compatibility input for sessions created by earlier deployments.
    // New sites are discovered on user handoff; a fresh service needs no site file.
    let sites: Vec<Site> = match std::env::var("ISOC_SITES_FILE") {
        Ok(path) => serde_json::from_slice(&std::fs::read(path)?)?,
        Err(std::env::VarError::NotPresent) => Vec::new(),
        Err(e) => return Err(e.into()),
    };
    let clock = Arc::new(SystemClock);
    let mut config = Config::new(&base, &format!("{base}/mcp"));
    if let Ok(extra) = std::env::var("ISOC_EXTRA_CALLBACKS") {
        config.extra_callbacks = serde_json::from_str(&extra)?;
    }
    if let Ok(policy) = std::env::var("ISOC_CALLBACK_POLICY") {
        config.callback_policy = serde_json::from_str(&policy)?;
    }
    if let Ok(clients) = std::env::var("ISOC_STATIC_CLIENTS") {
        config.static_clients = serde_json::from_str(&clients)?;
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
    let periodic_lock = state_lock.clone();
    let reaper = tokio::spawn(async move {
        let mut timer = tokio::time::interval(Duration::from_secs(5));
        loop {
            timer.tick().await;
            let c = periodic.clone();
            let lock = periodic_lock.clone();
            if !matches!(
                tokio::task::spawn_blocking(move || {
                    let _lock = lock;
                    c.reap()
                })
                .await,
                Ok(Ok(()))
            ) {
                eprintln!("periodic session reconciliation failed");
            }
        }
    });
    let listener = tokio::net::TcpListener::bind(bind).await?;
    println!("ISOC HTTP-only MCP listener ready");
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let result = axum::serve(listener, isoc_server::router(core, provider, clock))
        .with_graceful_shutdown(async move {
            tokio::select! { _ = tokio::signal::ctrl_c() => {}, _ = term.recv() => {} }
        })
        .await;
    reaper.abort();
    let _ = reaper.await;
    drop(state_lock);
    result?;
    Ok(())
}
