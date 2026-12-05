mod api;
mod config;
mod job;
mod vm;
mod worker;

use anyhow::{bail, Context, Result};
use config::Config;
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

#[tokio::main]
async fn main() {
    let command = std::env::args().nth(1).unwrap_or_else(|| "serve".into());
    let result = match command.as_str() {
        "serve" => serve().await,
        "spike" => spike().await,
        other => {
            eprintln!("unknown command {other:?}; use serve or spike");
            std::process::exit(2);
        }
    };

    if let Err(err) = result {
        eprintln!("FAIL: {err:#}");
        std::process::exit(1);
    }
}

async fn serve() -> Result<()> {
    let cfg = Config::load()?;
    let bind = cfg.bind;
    let state = api::AppState::new(cfg);
    let app = api::router(state);

    let listener = TcpListener::bind(bind)
        .await
        .with_context(|| format!("bind API at {bind}"))?;
    println!("listening on http://{bind}");
    axum::serve(listener, app).await?;
    Ok(())
}

async fn spike() -> Result<()> {
    let cfg = Config::load()?;

    let listener = TcpListener::bind(("0.0.0.0", 8080)).await?;
    tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((mut stream, _)) => {
                    let mut buf = [0u8; 64];
                    let _ = stream.read(&mut buf).await;
                    let _ = stream.write_all(b"ok\n").await;
                }
                Err(_) => break,
            }
        }
    });

    let mut vm = vm::Vm::boot(&cfg, "spike").await?;
    let boot = vm.wait_ready(Duration::from_secs(15)).await?;

    let allowed = vm.egress(&cfg.host_ip, 8080).await?;
    if allowed != "open" {
        bail!(
            "guest could not reach authorized target {}:8080: {allowed}",
            cfg.host_ip
        );
    }

    let blocked = vm.egress("1.1.1.1", 443).await?;
    if !blocked.starts_with("blocked") {
        bail!("guest reached the internet (expected blocked): {blocked}");
    }

    if boot >= Duration::from_secs(2) {
        bail!(
            "boot took {:.3}s, above the 2s M0 target",
            boot.as_secs_f64()
        );
    }

    vm.shutdown();

    println!("PASS microvm spike");
    println!("  boot: {:.3}s", boot.as_secs_f64());
    println!("  vsock ping: pong");
    println!("  target {}:8080: {allowed}", cfg.host_ip);
    println!("  internet 1.1.1.1:443: {blocked}");
    Ok(())
}
