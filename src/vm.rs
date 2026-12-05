use crate::config::Config;
use anyhow::{bail, Context, Result};
use serde_json::json;
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
    time::sleep,
};

const VSOCK_PORT: u32 = 1234;

pub struct Vm {
    run_dir: PathBuf,
    api_sock: PathBuf,
    vsock_uds: PathBuf,
    tap: String,
    child: Option<Child>,
    started: Option<Instant>,
}

impl Vm {
    pub async fn boot(cfg: &Config, id: &str) -> Result<Self> {
        let run_dir = cfg.work.join(id);
        let _ = fs::remove_dir_all(&run_dir);
        fs::create_dir_all(&run_dir).with_context(|| format!("create {}", run_dir.display()))?;

        let mut vm = Self {
            api_sock: run_dir.join("api.sock"),
            vsock_uds: run_dir.join("vsock.sock"),
            tap: cfg.tap.clone(),
            child: None,
            started: None,
            run_dir,
        };

        vm.setup_tap(cfg)?;
        vm.start_process(cfg)?;
        wait_api(&vm.api_sock).await?;
        vm.configure(cfg).await?;
        api_call(
            &vm.api_sock,
            "PUT",
            "/actions",
            Some(json!({"action_type": "InstanceStart"})),
        )
        .await?;
        vm.started = Some(Instant::now());
        Ok(vm)
    }

    fn setup_tap(&self, cfg: &Config) -> Result<()> {
        tap_delete(&self.tap);
        ip(&["tuntap", "add", "dev", self.tap.as_str(), "mode", "tap"])?;
        let prefix = cfg.host_prefix();
        ip(&["addr", "add", &prefix, "dev", self.tap.as_str()])?;
        ip(&["link", "set", self.tap.as_str(), "up"])?;
        Ok(())
    }

    fn start_process(&mut self, cfg: &Config) -> Result<()> {
        let log = fs::File::create(self.run_dir.join("firecracker.log"))?;
        let err = log.try_clone()?;
        let child = Command::new(&cfg.fc_bin)
            .arg("--api-sock")
            .arg(&self.api_sock)
            .arg("--id")
            .arg("vm")
            .stdout(Stdio::from(log))
            .stderr(Stdio::from(err))
            .spawn()
            .with_context(|| format!("starting {}", cfg.fc_bin.display()))?;
        self.child = Some(child);
        Ok(())
    }

    async fn configure(&self, cfg: &Config) -> Result<()> {
        let boot_args = format!(
            "console=ttyS0 reboot=k panic=1 pci=off nomodules root=/dev/vda ro rootfstype=ext4 rootflags=noload init=/init ip={}::{}:255.255.255.252::eth0:off",
            cfg.guest_ip, cfg.host_ip
        );

        api_call(
            &self.api_sock,
            "PUT",
            "/boot-source",
            Some(json!({
                "kernel_image_path": cfg.kernel,
                "boot_args": boot_args,
            })),
        )
        .await?;

        api_call(
            &self.api_sock,
            "PUT",
            "/drives/rootfs",
            Some(json!({
                "drive_id": "rootfs",
                "path_on_host": cfg.rootfs,
                "is_root_device": true,
                "is_read_only": true,
            })),
        )
        .await?;

        api_call(
            &self.api_sock,
            "PUT",
            "/machine-config",
            Some(json!({
                "vcpu_count": 1,
                "mem_size_mib": 128,
                "smt": false,
            })),
        )
        .await?;

        api_call(
            &self.api_sock,
            "PUT",
            "/vsock",
            Some(json!({
                "guest_cid": 3,
                "uds_path": self.vsock_uds,
            })),
        )
        .await?;

        api_call(
            &self.api_sock,
            "PUT",
            "/network-interfaces/eth0",
            Some(json!({
                "iface_id": "eth0",
                "host_dev_name": self.tap,
                "guest_mac": "AA:FC:00:00:00:01",
            })),
        )
        .await?;

        Ok(())
    }

    pub async fn wait_ready(&mut self, timeout: Duration) -> Result<Duration> {
        let started = self.started.context("VM was not started")?;
        let deadline = Instant::now() + timeout;
        let mut last = String::new();

        while Instant::now() < deadline {
            match tokio::time::timeout(
                Duration::from_secs(2),
                vsock_cmd(&self.vsock_uds, VSOCK_PORT, "ping"),
            )
            .await
            {
                Ok(Ok(reply)) if reply == "pong" => return Ok(started.elapsed()),
                Ok(Ok(reply)) => last = format!("unexpected reply {reply:?}"),
                Ok(Err(err)) => last = format!("{err:#}"),
                Err(_) => last = "vsock attempt timed out".into(),
            }
            sleep(Duration::from_millis(50)).await;
        }

        bail!("guest did not answer vsock within {timeout:?}: {last}")
    }

    pub async fn egress(&self, ip: &str, port: u16) -> Result<String> {
        vsock_cmd(&self.vsock_uds, VSOCK_PORT, &format!("egress {ip} {port}")).await
    }

    pub fn shutdown(&mut self) {
        self.cleanup();
    }

    fn cleanup(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        tap_delete(&self.tap);
        if std::env::var_os("FC_KEEP").is_none() {
            let _ = fs::remove_dir_all(&self.run_dir);
        } else {
            eprintln!("kept VM dir at {}", self.run_dir.display());
        }
    }
}

impl Drop for Vm {
    fn drop(&mut self) {
        self.cleanup();
    }
}

fn ip(args: &[&str]) -> Result<()> {
    let out = Command::new("ip")
        .args(args)
        .output()
        .context("running ip")?;
    if !out.status.success() {
        bail!(
            "ip {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

fn tap_delete(name: &str) {
    let _ = Command::new("ip").args(["link", "del", name]).output();
}

async fn wait_api(api_sock: &Path) -> Result<()> {
    for _ in 0..300 {
        if api_sock.exists() {
            if let Ok(stream) = UnixStream::connect(api_sock).await {
                drop(stream);
                return Ok(());
            }
        }
        sleep(Duration::from_millis(10)).await;
    }
    bail!(
        "Firecracker API socket did not appear at {}",
        api_sock.display()
    )
}

async fn api_call(
    api_sock: &Path,
    method: &str,
    path: &str,
    body: Option<serde_json::Value>,
) -> Result<()> {
    let payload = body.map(|v| v.to_string()).unwrap_or_default();
    let mut stream = UnixStream::connect(api_sock)
        .await
        .with_context(|| format!("connect API socket for {method} {path}"))?;
    let request = format!(
        "{method} {path} HTTP/1.0\r\nHost: localhost\r\nAccept: application/json\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        payload.len(),
        payload
    );
    stream.write_all(request.as_bytes()).await?;
    stream.flush().await?;

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    tokio::time::timeout(Duration::from_secs(5), reader.read_line(&mut status_line))
        .await
        .context("API response timeout")??;
    let status = status_line.trim_end().to_string();

    let mut content_length = 0usize;
    loop {
        let mut header = String::new();
        let n = tokio::time::timeout(Duration::from_secs(5), reader.read_line(&mut header))
            .await
            .context("API header timeout")??;
        if n == 0 || header == "\r\n" || header == "\n" {
            break;
        }
        if let Some(value) = header.to_ascii_lowercase().strip_prefix("content-length:") {
            content_length = value.trim().parse().unwrap_or(0);
        }
    }

    let mut response_body = vec![0u8; content_length];
    if content_length > 0 {
        tokio::time::timeout(
            Duration::from_secs(5),
            reader.read_exact(&mut response_body),
        )
        .await
        .context("API body timeout")??;
    }

    let text = String::from_utf8_lossy(&response_body);
    if !status.contains(" 20") {
        bail!("{method} {path} failed: {status}\n{text}");
    }
    Ok(())
}

async fn vsock_cmd(uds: &Path, port: u32, cmd: &str) -> Result<String> {
    let mut stream = UnixStream::connect(uds)
        .await
        .with_context(|| format!("connect vsock UDS {}", uds.display()))?;
    stream
        .write_all(format!("CONNECT {port}\n").as_bytes())
        .await?;
    let mut reader = BufReader::new(stream);

    let mut line = String::new();
    reader.read_line(&mut line).await?;
    if !line.starts_with("OK") {
        bail!("vsock handshake rejected: {:?}", line.trim());
    }

    reader
        .get_mut()
        .write_all(format!("{cmd}\n").as_bytes())
        .await?;
    reader.get_mut().flush().await?;

    line.clear();
    let n = tokio::time::timeout(Duration::from_secs(5), reader.read_line(&mut line))
        .await
        .context("vsock command timeout")??;
    if n == 0 {
        bail!("vsock connection closed before reply");
    }
    Ok(line.trim().to_string())
}
