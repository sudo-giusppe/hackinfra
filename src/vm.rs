use crate::{
    config::Config,
    inference::{self, ProxyConfig, TokenMeter},
    jail::{self, Jail, JailSpec, VmMeta},
    job::{Sandbox, Target},
};
use anyhow::{bail, Context, Result};
use serde_json::json;
use std::{
    fs,
    os::fd::AsRawFd,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicU32, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
    time::sleep,
};

const VSOCK_PORT: u32 = 1234;
const SUBNET_SLOTS: u32 = 250;

/// Stable address owned by the host side (outer namespace) that tests and
/// deployments can use as the authorized target.
pub const OUTER_TARGET_IP: &str = "10.200.255.1";

static VM_SEQ: AtomicU32 = AtomicU32::new(0);

pub struct Vm {
    id: String,
    run_dir: PathBuf,
    api_sock: PathBuf,
    vsock_uds: PathBuf,
    jail: Jail,
    sandbox: Sandbox,
    idx: u32,
    holder: Option<Child>,
    child: Option<Child>,
    started: Option<Instant>,
    proxy: Option<inference::ProxyHandle>,
    corpus: Option<crate::corpus::CorpusHandle>,
}

impl Vm {
    pub async fn boot(
        cfg: &Config,
        id: &str,
        target: &Target,
        evidence: Option<&Path>,
    ) -> Result<Self> {
        let idx = (VM_SEQ.fetch_add(1, Ordering::Relaxed) % SUBNET_SLOTS) + 1;
        let run_dir = cfg.work.join(id);
        fs::create_dir_all(&run_dir).with_context(|| format!("create {}", run_dir.display()))?;

        let jail = Jail::prepare(JailSpec {
            id,
            work: &run_dir,
            fc_bin: &cfg.fc_bin,
            kernel: &cfg.kernel,
            rootfs: &cfg.rootfs,
            evidence,
        })?;
        let api_sock = jail.host_api();
        let vsock_uds = jail.host_vsock();
        let sandbox = jail.sandbox();

        let mut vm = Self {
            id: id.to_string(),
            run_dir,
            api_sock,
            vsock_uds,
            jail,
            sandbox,
            idx,
            holder: None,
            child: None,
            started: None,
            proxy: None,
            corpus: None,
        };

        vm.setup_netns(cfg, target).await?;
        vm.start_process(cfg)?;
        if let Some(index) = &cfg.corpus {
            vm.corpus = Some(crate::corpus::spawn(&vm.vsock_uds, index.clone())?);
        }
        wait_api(&vm.api_sock).await?;
        vm.configure(evidence).await?;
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

    fn tap(&self) -> String {
        format!("tap{}", self.idx)
    }

    fn veth(&self) -> String {
        format!("veth{}", self.idx)
    }

    fn vpeer(&self) -> String {
        format!("vpeer{}", self.idx)
    }

    fn guest_ip(&self) -> String {
        format!("172.16.{}.2", self.idx)
    }

    fn guest_gateway(&self) -> String {
        format!("172.16.{}.1", self.idx)
    }

    fn veth_ip(&self) -> String {
        format!("10.200.{}.2", self.idx)
    }

    pub fn vpeer_ip(&self) -> String {
        format!("10.200.{}.1", self.idx)
    }

    /// Address the guest can use to reach host-side helpers (secret proxy).
    pub fn proxy_bind_ip(&self, shared: bool) -> String {
        if shared {
            self.guest_gateway()
        } else {
            self.vpeer_ip()
        }
    }

    async fn setup_netns(&mut self, cfg: &Config, target: &Target) -> Result<()> {
        let shared = cfg.net_mode == "shared";
        let pid = if shared {
            std::process::id()
        } else {
            let holder = Command::new("unshare")
                .args(["-n", "--", "sleep", "3600"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .context("spawn network namespace holder")?;
            let pid = holder.id();
            self.holder = Some(holder);
            self.wait_holder(pid).await?;
            pid
        };

        let tap = self.tap();
        let veth = self.veth();
        let vpeer = self.vpeer();

        if shared {
            // The runner namespace already has an uplink (container or
            // dedicated netns). Attach the TAP directly to it.
            let _ = Command::new("ip").args(["link", "del", &tap]).output();
            ip(&["tuntap", "add", "dev", &tap, "mode", "tap"])?;
        } else {
            nsenter(pid, &["ip", "link", "set", "lo", "up"])?;
            nsenter(pid, &["ip", "tuntap", "add", "dev", &tap, "mode", "tap"])?;
        }
        nsenter(
            pid,
            &[
                "ip",
                "addr",
                "add",
                &format!("{}/30", self.guest_gateway()),
                "dev",
                &tap,
            ],
        )?;
        nsenter(pid, &["ip", "link", "set", &tap, "up"])?;

        // UFW may drop host-input traffic before nftables accepts it. Insert an
        // explicit INPUT accept for the secret proxy on the VM TAP.
        let _ = Command::new("iptables")
            .args([
                "-I", "INPUT", "-i", &tap, "-p", "tcp", "--dport", "8088", "-j", "ACCEPT",
            ])
            .output();
        // Let authorized target traffic pass host firewalls; the nft allowlist
        // still drops every other destination, port and metadata request.
        let _ = Command::new("iptables")
            .args(["-I", "FORWARD", "-i", &tap, "-j", "ACCEPT"])
            .output();
        let _ = Command::new("iptables")
            .args(["-I", "FORWARD", "-o", &tap, "-j", "ACCEPT"])
            .output();
        for port in &target.ports {
            let _ = Command::new("iptables")
                .args([
                    "-I",
                    "INPUT",
                    "-i",
                    &tap,
                    "-p",
                    "tcp",
                    "--dport",
                    &port.to_string(),
                    "-j",
                    "ACCEPT",
                ])
                .output();
        }

        if !shared {
            let _ = Command::new("ip").args(["link", "del", &vpeer]).output();
            let _ = Command::new("ip").args(["link", "del", &veth]).output();
            ip(&["link", "add", &vpeer, "type", "veth", "peer", "name", &veth])?;
            ip(&["link", "set", &veth, "netns", &pid.to_string()])?;
            nsenter(
                pid,
                &[
                    "ip",
                    "addr",
                    "add",
                    &format!("{}/30", self.veth_ip()),
                    "dev",
                    &veth,
                ],
            )?;
            nsenter(pid, &["ip", "link", "set", &veth, "up"])?;

            ip(&[
                "addr",
                "add",
                &format!("{}/30", self.vpeer_ip()),
                "dev",
                &vpeer,
            ])?;
            ip(&["link", "set", &vpeer, "up"])?;
            let _ = Command::new("iptables")
                .args([
                    "-I", "INPUT", "-i", &vpeer, "-p", "tcp", "--dport", "8088", "-j", "ACCEPT",
                ])
                .output();
            for port in &target.ports {
                let _ = Command::new("iptables")
                    .args([
                        "-I",
                        "INPUT",
                        "-i",
                        &vpeer,
                        "-p",
                        "tcp",
                        "--dport",
                        &port.to_string(),
                        "-j",
                        "ACCEPT",
                    ])
                    .output();
            }
            ip(&[
                "route",
                "add",
                &format!("172.16.{}.0/30", self.idx),
                "via",
                &self.veth_ip(),
                "dev",
                &vpeer,
            ])?;

            nsenter(
                pid,
                &[
                    "ip",
                    "route",
                    "add",
                    "default",
                    "via",
                    &self.vpeer_ip(),
                    "dev",
                    &veth,
                ],
            )?;
        }

        nsenter_sh(
            pid,
            "echo 1 > /proc/sys/net/ipv4/ip_forward; \
             echo 0 > /proc/sys/net/ipv4/conf/all/rp_filter; \
             echo 0 > /proc/sys/net/ipv4/conf/default/rp_filter",
        )?;

        setup_host_nat(self.idx)?;
        apply_allowlist(pid, self.idx, &tap, target)?;
        Ok(())
    }

    async fn wait_holder(&mut self, pid: u32) -> Result<()> {
        let ns_path = format!("/proc/{pid}/ns/net");
        for _ in 0..200 {
            if Path::new(&ns_path).exists()
                && self
                    .holder
                    .as_mut()
                    .map(|child| child.try_wait().ok().flatten().is_none())
                    .unwrap_or(false)
            {
                return Ok(());
            }
            sleep(Duration::from_millis(10)).await;
        }
        bail!("network namespace holder {pid} did not start")
    }

    fn start_process(&mut self, cfg: &Config) -> Result<()> {
        let (holder, netns_path) = match &self.holder {
            Some(holder) => (holder.id(), format!("/proc/{}/ns/net", holder.id())),
            None => (std::process::id(), "/proc/self/ns/net".to_string()),
        };
        let holder_ticks = jail::start_ticks(holder).context("read holder start time")?;
        let netns = fs::File::open(&netns_path).context("open network namespace")?;

        let log = fs::File::create(self.run_dir.join("firecracker.log"))?;
        let err = log.try_clone()?;
        let mut cmd = Command::new("/firecracker");
        cmd.args(["--api-sock", "/run/api.sock", "--id", "vm"])
            .env_clear()
            .stdout(Stdio::from(log))
            .stderr(Stdio::from(err));
        self.jail.apply(&mut cmd, netns.as_raw_fd());

        let child = cmd
            .spawn()
            .with_context(|| format!("start jailed {}", cfg.fc_bin.display()))?;
        drop(netns);

        let pid = child.id();
        let ticks = jail::start_ticks(pid).context("read firecracker start time")?;
        let cgroup = jail::apply_cgroup(&cfg.cgroup_root, &self.id, pid);
        self.jail.set_cgroup(cgroup.clone());
        self.sandbox.cgroup = cgroup.clone();

        jail::write_meta(
            &self.run_dir,
            &VmMeta {
                id: self.id.clone(),
                pid,
                start_ticks: ticks,
                holder_pid: holder,
                holder_start_ticks: holder_ticks,
                idx: self.idx,
                started_at_ms: crate::job::now_ms(),
                cgroup: cgroup.strip_prefix("enforced:").map(str::to_string),
            },
        )?;

        self.child = Some(child);
        Ok(())
    }

    pub fn sandbox(&self) -> Sandbox {
        self.sandbox.clone()
    }

    pub fn provider_snapshot(&self) -> Option<inference::ProxySnapshot> {
        self.proxy.as_ref().map(|proxy| proxy.snapshot())
    }

    pub async fn pause(&self) -> Result<()> {
        api_call(
            &self.api_sock,
            "PATCH",
            "/vm",
            Some(json!({"state": "Paused"})),
        )
        .await
    }

    pub async fn resume(&self) -> Result<()> {
        api_call(
            &self.api_sock,
            "PATCH",
            "/vm",
            Some(json!({"state": "Resumed"})),
        )
        .await
    }

    async fn configure(&self, evidence: Option<&Path>) -> Result<()> {
        let boot_args = format!(
            "console=ttyS0 reboot=k panic=1 pci=off nomodules root=/dev/vda ro rootfstype=ext4 rootflags=noload init=/init ip={}::{}:255.255.255.252::eth0:off",
            self.guest_ip(),
            self.guest_gateway()
        );

        api_call(
            &self.api_sock,
            "PUT",
            "/boot-source",
            Some(json!({
                "kernel_image_path": "/kernel",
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
                "path_on_host": "/rootfs.ext4",
                "is_root_device": true,
                "is_read_only": true,
            })),
        )
        .await?;

        if evidence.is_some() {
            api_call(
                &self.api_sock,
                "PUT",
                "/drives/evidence",
                Some(json!({
                    "drive_id": "evidence",
                    "path_on_host": "/evidence.img",
                    "is_root_device": false,
                    "is_read_only": false,
                })),
            )
            .await?;
        }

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
                "uds_path": "/run/vsock.sock",
            })),
        )
        .await?;

        api_call(
            &self.api_sock,
            "PUT",
            "/network-interfaces/eth0",
            Some(json!({
                "iface_id": "eth0",
                "host_dev_name": self.tap(),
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

    pub async fn infer(&self, prompt: &str) -> Result<String> {
        vsock_cmd(&self.vsock_uds, VSOCK_PORT, &format!("infer {prompt}")).await
    }

    #[allow(dead_code)]
    pub async fn task(&self, id: &str) -> Result<String> {
        vsock_cmd(&self.vsock_uds, VSOCK_PORT, &format!("task {id}")).await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn investigate(
        &self,
        id: &str,
        host: &str,
        ports: &[u16],
        hostname: &str,
        proxy_ip: &str,
        scheme: &str,
        user_ref: &str,
        pass_ref: &str,
        login_url: &str,
    ) -> Result<String> {
        let ports = ports
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(",");
        vsock_cmd_timeout(
            &self.vsock_uds,
            VSOCK_PORT,
            &format!(
                "investigate {id} {host} {ports} {hostname} {proxy_ip} {scheme} {user_ref} {pass_ref} {login_url}"
            ),
            Duration::from_secs(240),
        )
        .await
    }

    pub async fn scan(
        &self,
        id: &str,
        host: &str,
        ports: &[u16],
        hostname: Option<&str>,
    ) -> Result<String> {
        let ports = ports
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let hostname = hostname.unwrap_or("");
        vsock_cmd_timeout(
            &self.vsock_uds,
            VSOCK_PORT,
            &format!("scan {id} {host} {ports} {hostname}"),
            Duration::from_secs(180),
        )
        .await
    }

    pub fn start_inference_proxy(&mut self, cfg: ProxyConfig) -> Result<Arc<TokenMeter>> {
        let handle = inference::spawn(&self.vsock_uds, cfg)?;
        let meter = handle.meter();
        self.proxy = Some(handle);
        Ok(meter)
    }

    pub fn shutdown(&mut self) {
        self.cleanup();
    }

    fn cleanup(&mut self) {
        if let Some(proxy) = self.proxy.take() {
            proxy.abort();
        }
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        if let Some(mut holder) = self.holder.take() {
            let _ = holder.kill();
            let _ = holder.wait();
        }
        let _ = Command::new("ip")
            .args(["link", "del", &self.vpeer()])
            .output();
        let _ = Command::new("ip")
            .args(["link", "del", &self.tap()])
            .output();
        let _ = Command::new("iptables")
            .args([
                "-D",
                "INPUT",
                "-i",
                &self.tap(),
                "-p",
                "tcp",
                "--dport",
                "8088",
                "-j",
                "ACCEPT",
            ])
            .output();
        let _ = Command::new("nft")
            .args([
                "delete",
                "table",
                "ip",
                &format!("hackinfra_nat_{}", self.idx),
            ])
            .output();
        let _ = Command::new("nft")
            .args(["delete", "table", "inet", &format!("hinv_{}", self.idx)])
            .output();
        if let Some(path) = self.sandbox.cgroup.strip_prefix("enforced:") {
            jail::cleanup_cgroup(path);
        }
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

fn nsenter(pid: u32, args: &[&str]) -> Result<()> {
    let out = Command::new("nsenter")
        .args(["-t", &pid.to_string(), "-n", "--"])
        .args(args)
        .output()
        .context("running nsenter")?;
    if !out.status.success() {
        bail!(
            "nsenter -t {pid} {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

fn nsenter_sh(pid: u32, script: &str) -> Result<()> {
    nsenter(pid, &["sh", "-c", script])
}

fn nsenter_stdin(pid: u32, args: &[&str], input: &str) -> Result<()> {
    use std::io::Write;

    let mut child = Command::new("nsenter")
        .args(["-t", &pid.to_string(), "-n", "--"])
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .context("spawn nsenter with stdin")?;
    child
        .stdin
        .as_mut()
        .context("nsenter stdin")?
        .write_all(input.as_bytes())?;
    let out = child.wait_with_output()?;
    if !out.status.success() {
        bail!(
            "nsenter -t {pid} {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

fn apply_allowlist(pid: u32, idx: u32, tap: &str, target: &Target) -> Result<()> {
    let ports = target
        .ports
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    let table = format!("hinv_{idx}");
    let _ = nsenter(pid, &["nft", "delete", "table", "inet", &table]);
    let rules = format!(
        r#"table inet {table} {{
  chain forward {{
    type filter hook forward priority 0; policy accept;
    iifname "{tap}" ip daddr 10.200.{idx}.1 tcp dport 8088 accept
    iifname "{tap}" ip daddr 172.16.{idx}.1 tcp dport 8088 accept
    iifname "{tap}" ip daddr != {host} drop
    iifname "{tap}" tcp dport != {{ {ports} }} drop
  }}
  chain input {{
    type filter hook input priority 0; policy accept;
    iifname "{tap}" tcp dport 8088 accept
    iifname "{tap}" ip daddr {host} tcp dport {{ {ports} }} accept
    iifname "{tap}" drop
  }}
}}
"#,
        host = target.host,
    );
    nsenter_stdin(pid, &["nft", "-f", "-"], &rules)
}

fn setup_host_nat(idx: u32) -> Result<()> {
    // Allow the guest subnet to reach external targets through the host
    // network namespace. The VM-side nftables still limits destinations.
    fs::write("/proc/sys/net/ipv4/ip_forward", "1\n").context("enable host IPv4 forwarding")?;
    let _ = Command::new("nft")
        .args(["delete", "table", "ip", &format!("hackinfra_nat_{idx}")])
        .output();
    let rules = format!(
        "table ip hackinfra_nat_{idx} {{\n\
         chain postrouting {{\n\
           type nat hook postrouting priority srcnat; policy accept;\n\
           ip saddr 172.16.{idx}.0/30 masquerade\n\
         }}\n\
         }}\n"
    );
    nft_host(&rules).with_context(|| format!("install NAT for VM {idx}"))
}

fn nft_host(script: &str) -> Result<()> {
    use std::io::Write;
    let mut child = Command::new("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .context("spawn nft for host NAT")?;
    child
        .stdin
        .as_mut()
        .context("nft stdin")?
        .write_all(script.as_bytes())?;
    let out = child.wait_with_output()?;
    if !out.status.success() {
        bail!(
            "nft host rule failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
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
    vsock_cmd_timeout(uds, port, cmd, Duration::from_secs(30)).await
}

async fn vsock_cmd_timeout(uds: &Path, port: u32, cmd: &str, timeout: Duration) -> Result<String> {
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
    let n = tokio::time::timeout(timeout, reader.read_line(&mut line))
        .await
        .context("vsock command timeout")??;
    if n == 0 {
        bail!("vsock connection closed before reply");
    }
    Ok(line.trim().to_string())
}
