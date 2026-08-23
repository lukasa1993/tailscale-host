use std::fs::{self, OpenOptions};
use std::io::{Read as IoRead, Write as IoWrite};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use tailscale_embassy_core::control::{ControlClient, ControlConfig};
use tailscale_embassy_core::derp::{DerpClient, MIN_DERP_FRAME_BUFFER};
use tailscale_embassy_core::{
    Endpoint, KeySet, MachinePrivateKey, NodePrivateKey, Storage, TlsTransport, TransportError,
};
use zeroize::Zeroize;

use crate::HostRng;

const CONTROL_HOST: &str = "controlplane.tailscale.com";
const CONTROL_PORT: u16 = 443;
const KEY_FILE_MAGIC: &[u8; 8] = b"TSEMBY01";
const KEY_FILE_LEN: usize = KEY_FILE_MAGIC.len() + 64;
const NETWORK_TIMEOUT: Duration = Duration::from_secs(45);

pub struct LiveResult {
    pub local_ipv4: Ipv4Addr,
    pub peer_count: usize,
    pub derp_region: u16,
    pub derp_hostname: String,
}

pub fn run(auth_key: &str) -> Result<LiveResult, String> {
    if auth_key.is_empty() {
        return Err("TAILSCALE_AUTH_KEY is empty".into());
    }
    pollster::block_on(run_async(auth_key))
}

async fn run_async(auth_key: &str) -> Result<LiveResult, String> {
    let endpoint = resolve_ipv4(CONTROL_HOST, CONTROL_PORT)?;
    let mut storage = FileStorage::new(default_key_path()?);
    let mut protocol_rng = HostRng;
    let keys = KeySet::load_or_generate(&mut storage, &mut protocol_rng)
        .await
        .map_err(|error| format!("machine/node key storage failed: {error:?}"))?;

    let mut control = ControlClient::connect(
        HostTls::new(),
        HostTls::new(),
        ControlConfig {
            hostname: CONTROL_HOST,
            endpoint,
            device_hostname: "bluenordic-embassy",
            ephemeral: false,
        },
        &keys,
        &mut protocol_rng,
        &mut [0u8; 4096],
    )
    .await
    .map_err(|error| format!("control connection failed: {error:?}"))?;

    let mut auth_scratch = [0u8; 4096];
    let mut registration_body = [0u8; 8192];
    let registration_result = control
        .register(auth_key, false, &mut auth_scratch, &mut registration_body)
        .await;
    auth_scratch.zeroize();
    registration_body.zeroize();
    let registration =
        registration_result.map_err(|error| format!("registration request failed: {error:?}"))?;
    if !registration.machine_authorized || registration.node_key_expired {
        return Err("control server did not authorize the node".into());
    }

    let mut map_request = [0u8; 4096];
    control
        .start_map(&mut map_request)
        .await
        .map_err(|error| format!("map stream start failed: {error:?}"))?;
    map_request.zeroize();
    let mut map_json = [0u8; 32 * 1024];
    let map = control
        .next_map(&mut map_json)
        .await
        .map_err(|error| format!("initial map failed: {error:?}"))?;
    map_json.zeroize();

    let local_ipv4 = map
        .local_ipv4
        .ok_or_else(|| "control map did not contain a local IPv4 address".to_string())?;
    let peer_count = map.peers.len();
    let derp_region = map.derp.region_id;
    let derp_hostname = map.derp.hostname.as_str().to_owned();
    let derp_address = match map.derp.ipv4 {
        Some(address) => address,
        None => resolve_ipv4(&derp_hostname, map.derp.port)?.address,
    };
    let derp_endpoint = Endpoint::new(derp_address, map.derp.port);

    let mut derp_http = [0u8; 512];
    let mut derp_frame = [0u8; MIN_DERP_FRAME_BUFFER];
    let mut derp = DerpClient::connect(
        HostTls::new(),
        derp_endpoint,
        &derp_hostname,
        keys.node.clone(),
        &mut protocol_rng,
        &mut derp_http,
        &mut derp_frame,
    )
    .await
    .map_err(|error| format!("DERP connection failed: {error:?}"))?;
    if !derp.is_ready() {
        return Err("DERP identity handshake did not reach ready state".into());
    }
    derp.close()
        .await
        .map_err(|error| format!("DERP close failed: {error:?}"))?;
    control
        .close()
        .await
        .map_err(|error| format!("control close failed: {error:?}"))?;

    Ok(LiveResult {
        local_ipv4,
        peer_count,
        derp_region,
        derp_hostname,
    })
}

fn resolve_ipv4(hostname: &str, port: u16) -> Result<Endpoint, String> {
    (hostname, port)
        .to_socket_addrs()
        .map_err(|error| format!("DNS resolution for {hostname} failed: {error}"))?
        .find_map(|endpoint| match endpoint.ip() {
            IpAddr::V4(address) => Some(Endpoint::new(address, endpoint.port())),
            IpAddr::V6(_) => None,
        })
        .ok_or_else(|| format!("DNS resolution for {hostname} returned no IPv4 address"))
}

struct HostTls {
    stream: Option<StreamOwned<ClientConnection, TcpStream>>,
}

impl HostTls {
    const fn new() -> Self {
        Self { stream: None }
    }

    fn stream_mut(
        &mut self,
    ) -> Result<&mut StreamOwned<ClientConnection, TcpStream>, TransportError> {
        self.stream.as_mut().ok_or(TransportError::State)
    }
}

impl TlsTransport for HostTls {
    async fn connect_verified(
        &mut self,
        endpoint: Endpoint,
        server_name: &str,
    ) -> Result<(), TransportError> {
        if self.stream.is_some() {
            return Err(TransportError::State);
        }
        let address = SocketAddr::new(IpAddr::V4(endpoint.address), endpoint.port);
        let socket = TcpStream::connect_timeout(&address, NETWORK_TIMEOUT)
            .map_err(|_| TransportError::Connect)?;
        socket
            .set_read_timeout(Some(NETWORK_TIMEOUT))
            .map_err(|_| TransportError::Connect)?;
        socket
            .set_write_timeout(Some(NETWORK_TIMEOUT))
            .map_err(|_| TransportError::Connect)?;
        socket
            .set_nodelay(true)
            .map_err(|_| TransportError::Connect)?;

        let _ = rustls::crypto::ring::default_provider().install_default();
        let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let config = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let name = ServerName::try_from(server_name.to_owned())
            .map_err(|_| TransportError::Authentication)?;
        let connection = ClientConnection::new(Arc::new(config), name)
            .map_err(|_| TransportError::Authentication)?;
        let mut stream = StreamOwned::new(connection, socket);
        while stream.conn.is_handshaking() {
            stream
                .conn
                .complete_io(&mut stream.sock)
                .map_err(|_| TransportError::Authentication)?;
        }
        self.stream = Some(stream);
        Ok(())
    }

    async fn read(&mut self, out: &mut [u8]) -> Result<usize, TransportError> {
        IoRead::read(self.stream_mut()?, out).map_err(|_| TransportError::Read)
    }

    async fn write(&mut self, data: &[u8]) -> Result<usize, TransportError> {
        IoWrite::write(self.stream_mut()?, data).map_err(|_| TransportError::Write)
    }

    async fn flush(&mut self) -> Result<(), TransportError> {
        IoWrite::flush(self.stream_mut()?).map_err(|_| TransportError::Write)
    }

    async fn close(&mut self) -> Result<(), TransportError> {
        let Some(mut stream) = self.stream.take() else {
            return Ok(());
        };
        stream.conn.send_close_notify();
        IoWrite::flush(&mut stream).map_err(|_| TransportError::Write)
    }
}

struct FileStorage {
    path: PathBuf,
}

impl FileStorage {
    fn new(path: PathBuf) -> Self {
        Self { path }
    }
}

impl Storage for FileStorage {
    type Error = std::io::Error;

    async fn load_keys(&mut self) -> Result<Option<KeySet>, Self::Error> {
        let mut bytes = match fs::read(&self.path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        #[cfg(unix)]
        if fs::metadata(&self.path)?.mode() & 0o077 != 0 {
            bytes.zeroize();
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "host key file permissions are broader than 0600",
            ));
        }
        if bytes.len() != KEY_FILE_LEN || &bytes[..KEY_FILE_MAGIC.len()] != KEY_FILE_MAGIC {
            bytes.zeroize();
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "host key file has an invalid format",
            ));
        }
        let mut machine = bytes[8..40].try_into().expect("validated key file length");
        let mut node = bytes[40..72].try_into().expect("validated key file length");
        bytes.zeroize();
        let keys = KeySet {
            machine: MachinePrivateKey::from_bytes(machine),
            node: NodePrivateKey::from_bytes(node),
        };
        machine.zeroize();
        node.zeroize();
        Ok(Some(keys))
    }

    async fn store_keys(&mut self, keys: &KeySet) -> Result<(), Self::Error> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }
        let temporary = self.path.with_extension("tmp");
        let mut bytes = [0u8; KEY_FILE_LEN];
        bytes[..8].copy_from_slice(KEY_FILE_MAGIC);
        bytes[8..40].copy_from_slice(keys.machine.storage_bytes());
        bytes[40..72].copy_from_slice(keys.node.storage_bytes());
        let result = write_private_file(&temporary, &bytes)
            .and_then(|()| fs::rename(&temporary, &self.path));
        bytes.zeroize();
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        result
    }
}

fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), std::io::Error> {
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

fn default_key_path() -> Result<PathBuf, String> {
    std::env::current_dir()
        .map(|directory| directory.join("target/tailscale-host-keys.bin"))
        .map_err(|error| format!("cannot locate host key storage: {error}"))
}
