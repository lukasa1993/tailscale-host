use std::fs::{self, OpenOptions};
use std::io::{Read as IoRead, Write as IoWrite};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::thread;
use std::time::Duration;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use tailscale_embassy_core::control::{ControlClient, ControlConfig, ControlMap, MapEvent};
use tailscale_embassy_core::derp::{DerpClient, DerpIncoming, MIN_DERP_FRAME_BUFFER};
use tailscale_embassy_core::disco::{DiscoSession, looks_like_disco};
use tailscale_embassy_core::tunnel::{FixedPeerTunnel, Inbound, WIREGUARD_BUFFER_SIZE};
use tailscale_embassy_core::{
    DiscoPrivateKey, Endpoint, KeySet, MachinePrivateKey, NodePrivateKey, NodePublicKey, Storage,
    TlsTransport, TransportError,
};
use zeroize::Zeroize;

use crate::{HostClock, HostRng};

const CONTROL_HOST: &str = "controlplane.tailscale.com";
const CONTROL_PORT: u16 = 443;
const DEVICE_HOSTNAME: &str = "bluenordic-embassy";
const KEY_FILE_MAGIC: &[u8; 8] = b"TSEMBY01";
const KEY_FILE_LEN: usize = KEY_FILE_MAGIC.len() + 64;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(45);
// Upstream control and DERP clients use a 120-second receive watchdog. Keep
// the host socket slightly above that so protocol supervision, not an earlier
// arbitrary timeout, decides when the session is stale.
const READ_IDLE_TIMEOUT: Duration = Duration::from_secs(125);
const WRITE_TIMEOUT: Duration = Duration::from_secs(45);
const MAX_RECONNECT_BACKOFF: Duration = Duration::from_secs(5);
// The control reconnect future owns bounded Noise, H2, and map buffers. Give
// the std-only diagnostic threads explicit stacks instead of relying on the
// platform's smaller default thread stack.
const SUPERVISOR_STACK_SIZE: usize = 8 * 1024 * 1024;

pub struct LiveResult {
    pub local_ipv4: Ipv4Addr,
    pub peer_count: usize,
    pub home_derp_region: u16,
    pub derp_region: u16,
    pub derp_hostname: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct RelayTarget {
    generation: u64,
    region: u16,
    hostname: String,
    endpoint: Endpoint,
}

pub fn run(auth_key: &str) -> Result<LiveResult, String> {
    if auth_key.is_empty() {
        return Err("TAILSCALE_AUTH_KEY is empty".into());
    }
    let one_shot = std::env::var("TAILSCALE_LIVE_ONESHOT").as_deref() == Ok("1");
    let stop = Arc::new(AtomicBool::new(false));
    if !one_shot {
        let signal_stop = Arc::clone(&stop);
        ctrlc::set_handler(move || signal_stop.store(true, Ordering::Release))
            .map_err(|error| format!("cannot install Ctrl-C handler: {error}"))?;
    }
    pollster::block_on(run_async(auth_key, stop, one_shot))
}

async fn run_async(
    auth_key: &str,
    stop: Arc<AtomicBool>,
    one_shot: bool,
) -> Result<LiveResult, String> {
    let endpoint = resolve_ipv4(CONTROL_HOST, CONTROL_PORT)?;
    let mut storage = FileStorage::new(default_key_path()?);
    let mut protocol_rng = HostRng;
    let keys = KeySet::load_or_generate(&mut storage, &mut protocol_rng)
        .await
        .map_err(|error| format!("machine/node key storage failed: {error:?}"))?;
    let disco_key = DiscoPrivateKey::generate(&mut protocol_rng)
        .map_err(|_| "disco key entropy failed".to_string())?;

    let mut control = ControlClient::connect(
        HostTls::new(),
        HostTls::new(),
        ControlConfig {
            hostname: CONTROL_HOST,
            endpoint,
            device_hostname: DEVICE_HOSTNAME,
            disco_key: &disco_key,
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
    let mut map = control
        .next_map(&mut map_json)
        .await
        .map_err(|error| format!("initial map failed: {error:?}"))?;
    map_json.zeroize();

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
    derp.note_preferred(true)
        .await
        .map_err(|error| format!("DERP preferred notification failed: {error:?}"))?;

    // A peer can only discover this node through DERP after control learns
    // which region is actively subscribed. Reconnect so the non-streaming
    // endpoint update cannot race the existing long-poll response body.
    control
        .close()
        .await
        .map_err(|error| format!("initial control close failed: {error:?}"))?;
    let (new_control, new_map) = connect_map(
        &keys,
        &disco_key,
        &mut protocol_rng,
        derp_region,
        &mut map_request,
        &mut map_json,
    )
    .await
    .map_err(|error| format!("DERP home update failed: {error}"))?;
    control = new_control;
    map = new_map;
    map_request.zeroize();
    map_json.zeroize();
    if map.derp.region_id != derp_region {
        return Err("control changed DERP region during initial endpoint update".into());
    }

    let local_ipv4 = map
        .local_ipv4
        .ok_or_else(|| "refreshed control map omitted the local IPv4 address".to_string())?;
    let peer_count = map.peers.len();
    // The self node in a response can omit its DERP field even after the
    // endpoint update. A successful update response plus the active preferred
    // DERP connection is the authoritative local state.
    let home_derp_region = derp_region;

    let result = LiveResult {
        local_ipv4,
        peer_count,
        home_derp_region,
        derp_region,
        derp_hostname: derp_hostname.clone(),
    };

    if one_shot {
        derp.close()
            .await
            .map_err(|error| format!("DERP close failed: {error:?}"))?;
        control
            .close()
            .await
            .map_err(|error| format!("control close failed: {error:?}"))?;
        return Ok(result);
    }

    println!(
        "Tailscale node online: address={}, peers={}, DERP={} (region {}, home {}); Ctrl-C stops it",
        result.local_ipv4,
        result.peer_count,
        result.derp_hostname,
        result.derp_region,
        result.home_derp_region
    );

    let relay = Arc::new(Mutex::new(RelayTarget {
        generation: 1,
        region: derp_region,
        hostname: derp_hostname,
        endpoint: derp_endpoint,
    }));
    let shared_map = Arc::new(Mutex::new(map.clone()));
    let control_keys = keys.clone();
    let control_disco_key = disco_key.clone();
    let derp_node_key = keys.node.clone();
    let derp_disco_key = disco_key;
    let control_stop = Arc::clone(&stop);
    let derp_stop = Arc::clone(&stop);
    let control_relay = Arc::clone(&relay);
    let derp_relay = Arc::clone(&relay);
    let control_map = Arc::clone(&shared_map);
    let derp_map = Arc::clone(&shared_map);

    let session_result = thread::scope(|scope| {
        let control_task = thread::Builder::new()
            .name("tailscale-control".into())
            .stack_size(SUPERVISOR_STACK_SIZE)
            .spawn_scoped(scope, move || {
                maintain_control(
                    control,
                    map,
                    control_keys,
                    control_disco_key,
                    control_stop,
                    control_relay,
                    control_map,
                )
            })
            .map_err(|error| format!("cannot start control supervisor: {error}"))?;
        let derp_task = thread::Builder::new()
            .name("tailscale-derp".into())
            .stack_size(SUPERVISOR_STACK_SIZE)
            .spawn_scoped(scope, move || {
                maintain_derp(
                    derp,
                    derp_node_key,
                    derp_disco_key,
                    derp_stop,
                    derp_relay,
                    derp_map,
                    &mut derp_http,
                )
            })
            .map_err(|error| format!("cannot start DERP supervisor: {error}"))?;

        let control_result = control_task
            .join()
            .map_err(|_| "control supervisor panicked".to_string())?;
        stop.store(true, Ordering::Release);
        let derp_result = derp_task
            .join()
            .map_err(|_| "DERP supervisor panicked".to_string())?;
        control_result.and(derp_result)
    });
    session_result?;
    Ok(result)
}

fn maintain_control(
    mut control: ControlClient<HostTls>,
    mut map: ControlMap,
    keys: KeySet,
    disco_key: DiscoPrivateKey,
    stop: Arc<AtomicBool>,
    relay: Arc<Mutex<RelayTarget>>,
    shared_map: Arc<Mutex<ControlMap>>,
) -> Result<(), String> {
    let mut map_json = [0u8; 32 * 1024];
    let mut scratch = [0u8; 4096];
    let mut rng = HostRng;
    let mut backoff = HostBackoff::default();
    let mut last_ping_url = String::new();
    let mut saw_keepalive = false;

    while !stop.load(Ordering::Acquire) {
        match pollster::block_on(control.next_map_update(&mut map, &mut map_json)) {
            Ok(event) => {
                map_json.zeroize();
                backoff.reset();
                let changed = matches!(&event, MapEvent::Changed { .. });
                let keepalive = matches!(&event, MapEvent::KeepAlive { .. });
                let ping_url = match event {
                    MapEvent::KeepAlive { ping_url } | MapEvent::Changed { ping_url } => ping_url,
                };
                if let Some(url) = ping_url
                    && url.as_str() != last_ping_url
                {
                    last_ping_url.clear();
                    last_ping_url.push_str(url.as_str());
                    if let Err(error) = answer_control_ping(url.as_str()) {
                        eprintln!("control liveness callback failed: {error}");
                    }
                }
                if changed {
                    update_relay_from_map(&relay, &map)?;
                    *lock_map(&shared_map)? = map.clone();
                } else if keepalive && !saw_keepalive {
                    saw_keepalive = true;
                    eprintln!("control map keepalive observed");
                }
                continue;
            }
            Err(error) => {
                map_json.zeroize();
                if stop.load(Ordering::Acquire) {
                    break;
                }
                eprintln!("control map stream lost ({error:?}); reconnecting");
                let _ = pollster::block_on(control.close());
            }
        }

        loop {
            if !backoff.wait(&stop) {
                return Ok(());
            }
            let preferred_derp = lock_relay(&relay)?.region;
            match pollster::block_on(connect_map(
                &keys,
                &disco_key,
                &mut rng,
                preferred_derp,
                &mut scratch,
                &mut map_json,
            )) {
                Ok((new_control, new_map)) => {
                    control = new_control;
                    map = new_map;
                    map_json.zeroize();
                    scratch.zeroize();
                    update_relay_from_map(&relay, &map)?;
                    *lock_map(&shared_map)? = map.clone();
                    backoff.reset();
                    eprintln!("control map stream reconnected");
                    break;
                }
                Err(error) => {
                    map_json.zeroize();
                    scratch.zeroize();
                    eprintln!("control reconnect failed: {error}");
                }
            }
        }
    }

    let _ = pollster::block_on(control.close());
    Ok(())
}

async fn connect_map(
    keys: &KeySet,
    disco_key: &DiscoPrivateKey,
    rng: &mut HostRng,
    preferred_derp: u16,
    scratch: &mut [u8],
    map_json: &mut [u8],
) -> Result<(ControlClient<HostTls>, ControlMap), String> {
    let endpoint = resolve_ipv4(CONTROL_HOST, CONTROL_PORT)?;
    let mut control = ControlClient::connect(
        HostTls::new(),
        HostTls::new(),
        ControlConfig {
            hostname: CONTROL_HOST,
            endpoint,
            device_hostname: DEVICE_HOSTNAME,
            disco_key,
        },
        keys,
        rng,
        scratch,
    )
    .await
    .map_err(|error| format!("control transport: {error:?}"))?;
    control
        .update_home_derp(preferred_derp, scratch, map_json)
        .await
        .map_err(|error| format!("DERP home endpoint update: {error:?}"))?;
    map_json.zeroize();
    control
        .start_map(scratch)
        .await
        .map_err(|error| format!("map stream: {error:?}"))?;
    let map = control
        .next_map(map_json)
        .await
        .map_err(|error| format!("initial map: {error:?}"))?;
    Ok((control, map))
}

fn update_relay_from_map(relay: &Mutex<RelayTarget>, map: &ControlMap) -> Result<(), String> {
    let hostname = map.derp.hostname.as_str();
    let address = match map.derp.ipv4 {
        Some(address) => address,
        None => resolve_ipv4(hostname, map.derp.port)?.address,
    };
    let endpoint = Endpoint::new(address, map.derp.port);
    let mut current = lock_relay(relay)?;
    if current.region != map.derp.region_id
        || current.hostname != hostname
        || current.endpoint != endpoint
    {
        current.generation = current.generation.saturating_add(1);
        current.region = map.derp.region_id;
        current.hostname.clear();
        current.hostname.push_str(hostname);
        current.endpoint = endpoint;
        eprintln!("control selected a new DERP relay; reconnect scheduled");
    }
    Ok(())
}

fn lock_relay(relay: &Mutex<RelayTarget>) -> Result<MutexGuard<'_, RelayTarget>, String> {
    relay
        .lock()
        .map_err(|_| "relay target lock was poisoned".to_string())
}

fn lock_map(map: &Mutex<ControlMap>) -> Result<MutexGuard<'_, ControlMap>, String> {
    map.lock()
        .map_err(|_| "control map lock was poisoned".to_string())
}

enum DerpConnectionEnd {
    Stop,
    Reconnect(Option<Duration>),
}

struct TunnelBinding {
    stable_id: String,
    peer_id: u64,
    local_address: Ipv4Addr,
    peer_address: Ipv4Addr,
    peer_key: NodePublicKey,
    tunnel: FixedPeerTunnel,
}

impl TunnelBinding {
    fn matches(
        &self,
        stable_id: &str,
        peer_id: u64,
        local_address: Ipv4Addr,
        peer_address: Ipv4Addr,
        peer_key: NodePublicKey,
    ) -> bool {
        self.stable_id == stable_id
            && self.peer_id == peer_id
            && self.local_address == local_address
            && self.peer_address == peer_address
            && self.peer_key == peer_key
    }
}

fn maintain_derp<'a>(
    mut initial: DerpClient<'a, HostTls>,
    node_key: NodePrivateKey,
    disco_key: DiscoPrivateKey,
    stop: Arc<AtomicBool>,
    relay: Arc<Mutex<RelayTarget>>,
    shared_map: Arc<Mutex<ControlMap>>,
    http_scratch: &mut [u8],
) -> Result<(), String> {
    let initial_generation = lock_relay(&relay)?.generation;
    let mut backoff = HostBackoff::default();
    let mut rng = HostRng;
    let clock = HostClock::new();
    let disco = DiscoSession::new(disco_key);
    let mut binding = None;
    let first_end = drive_derp_connection(
        &mut initial,
        initial_generation,
        &stop,
        &relay,
        &shared_map,
        &node_key,
        &disco,
        &clock,
        &mut rng,
        &mut binding,
        &mut backoff,
    );
    let _ = pollster::block_on(initial.close());
    let frame_buffer = initial.release_frame_buffer();

    let mut next_delay = match first_end? {
        DerpConnectionEnd::Stop => return Ok(()),
        DerpConnectionEnd::Reconnect(delay) => delay,
    };
    loop {
        if let Some(delay) = next_delay.take() {
            if !wait_with_stop(delay, &stop) {
                return Ok(());
            }
        } else if !backoff.wait(&stop) {
            return Ok(());
        }
        if stop.load(Ordering::Acquire) {
            return Ok(());
        }

        let target = lock_relay(&relay)?.clone();
        match pollster::block_on(DerpClient::connect(
            HostTls::new(),
            target.endpoint,
            &target.hostname,
            node_key.clone(),
            &mut rng,
            http_scratch,
            &mut *frame_buffer,
        )) {
            Ok(mut client) => {
                if let Err(error) = pollster::block_on(client.note_preferred(true)) {
                    eprintln!("DERP preferred notification failed ({error:?}); reconnecting");
                    let _ = pollster::block_on(client.close());
                    continue;
                }
                eprintln!("DERP region {} reconnected", target.region);
                let end = drive_derp_connection(
                    &mut client,
                    target.generation,
                    &stop,
                    &relay,
                    &shared_map,
                    &node_key,
                    &disco,
                    &clock,
                    &mut rng,
                    &mut binding,
                    &mut backoff,
                );
                let _ = pollster::block_on(client.close());
                next_delay = match end? {
                    DerpConnectionEnd::Stop => return Ok(()),
                    DerpConnectionEnd::Reconnect(delay) => delay,
                };
            }
            Err(error) => {
                eprintln!("DERP reconnect failed ({error:?})");
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn drive_derp_connection(
    client: &mut DerpClient<'_, HostTls>,
    generation: u64,
    stop: &AtomicBool,
    relay: &Mutex<RelayTarget>,
    shared_map: &Mutex<ControlMap>,
    node_key: &NodePrivateKey,
    disco: &DiscoSession,
    clock: &HostClock,
    rng: &mut HostRng,
    binding: &mut Option<TunnelBinding>,
    backoff: &mut HostBackoff,
) -> Result<DerpConnectionEnd, String> {
    let mut packet = [0u8; 2048];
    let mut cleartext = [0u8; WIREGUARD_BUFFER_SIZE];
    let mut outbound = [0u8; WIREGUARD_BUFFER_SIZE];
    let mut saw_activity = false;
    loop {
        if stop.load(Ordering::Acquire) {
            return Ok(DerpConnectionEnd::Stop);
        }
        match pollster::block_on(client.receive(&mut packet)) {
            Ok(DerpIncoming::Activity) => {
                backoff.reset();
                if !saw_activity {
                    saw_activity = true;
                    eprintln!("DERP keepalive/ping activity observed");
                }
            }
            Ok(DerpIncoming::Packet { source, len }) => {
                backoff.reset();
                handle_derp_packet(
                    client,
                    source,
                    &packet[..len],
                    shared_map,
                    node_key,
                    disco,
                    clock,
                    rng,
                    binding,
                    &mut cleartext,
                    &mut outbound,
                )?;
            }
            Ok(DerpIncoming::PeerGone(peer)) => {
                backoff.reset();
                if binding
                    .as_ref()
                    .is_some_and(|binding| binding.peer_key == peer)
                {
                    *binding = None;
                }
            }
            Ok(DerpIncoming::Health { len }) => {
                backoff.reset();
                if len == 0 {
                    eprintln!("DERP health restored");
                } else {
                    eprintln!("DERP reported an unhealthy connection ({len} bytes)");
                }
            }
            Ok(DerpIncoming::Restarting {
                reconnect_in_ms,
                try_for_ms: _,
            }) => {
                return Ok(DerpConnectionEnd::Reconnect(Some(Duration::from_millis(
                    u64::from(reconnect_in_ms),
                ))));
            }
            Err(error) => {
                if stop.load(Ordering::Acquire) {
                    return Ok(DerpConnectionEnd::Stop);
                }
                eprintln!("DERP receive failed ({error:?}); reconnecting");
                return Ok(DerpConnectionEnd::Reconnect(None));
            }
        }
        if lock_relay(relay)?.generation != generation {
            return Ok(DerpConnectionEnd::Reconnect(Some(Duration::ZERO)));
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_derp_packet(
    client: &mut DerpClient<'_, HostTls>,
    source_key: NodePublicKey,
    datagram: &[u8],
    shared_map: &Mutex<ControlMap>,
    node_key: &NodePrivateKey,
    disco: &DiscoSession,
    clock: &HostClock,
    rng: &mut HostRng,
    binding: &mut Option<TunnelBinding>,
    cleartext: &mut [u8; WIREGUARD_BUFFER_SIZE],
    outbound: &mut [u8; WIREGUARD_BUFFER_SIZE],
) -> Result<(), String> {
    // Resolve every DERP source through the latest authenticated map. The
    // address is never configured as a literal and key/address rotation
    // replaces the bounded one-peer WireGuard state.
    let map = lock_map(shared_map)?.clone();
    let Some(local_address) = map.local_ipv4 else {
        return Ok(());
    };
    let Some(peer) = map.peers.iter().find(|peer| peer.key == source_key) else {
        return Ok(());
    };
    if looks_like_disco(datagram) {
        let ping = match disco.receive_ping(datagram) {
            Ok(ping) => ping,
            Err(_) => return Ok(()),
        };
        if peer.disco_key != Some(ping.source)
            || ping
                .node_key
                .is_some_and(|claimed_node| claimed_node != source_key)
        {
            return Ok(());
        }
        let pong = disco
            .build_derp_pong(ping.source, ping.tx_id, map.derp.region_id, rng, outbound)
            .map_err(|error| format!("DERP disco Pong construction failed: {error:?}"))?;
        pollster::block_on(client.send(source_key, pong))
            .map_err(|error| format!("DERP disco Pong failed: {error:?}"))?;
        eprintln!("answered authenticated disco Ping through DERP");
        return Ok(());
    }
    let Some(peer_address) = peer.addresses.first().copied() else {
        return Ok(());
    };

    let matches = binding.as_ref().is_some_and(|binding| {
        binding.matches(
            peer.stable_id.as_str(),
            peer.id,
            local_address,
            peer_address,
            source_key,
        )
    });
    if !matches {
        eprintln!(
            "starting bounded WireGuard state for mapped peer {}",
            peer_address
        );
        *binding = Some(TunnelBinding {
            stable_id: peer.stable_id.as_str().to_owned(),
            peer_id: peer.id,
            local_address,
            peer_address,
            peer_key: source_key,
            tunnel: FixedPeerTunnel::new(node_key, local_address, source_key, peer_address)
                .map_err(|error| format!("mapped peer tunnel setup failed: {error:?}"))?,
        });
    }

    let tunnel = &mut binding.as_mut().expect("binding was installed").tunnel;
    let incoming = match tunnel.receive(clock, rng, false, datagram, cleartext) {
        Ok(incoming) => incoming,
        // A mapped peer can send stale, replayed, or malformed traffic. Drop
        // it without allowing untrusted input to reset the DERP connection.
        Err(error) => {
            eprintln!(
                "dropped mapped WireGuard datagram ({} bytes): {error:?}",
                datagram.len()
            );
            return Ok(());
        }
    };
    match incoming {
        Inbound::Reply(reply) => {
            let reply_len = reply.datagram.len();
            pollster::block_on(client.send(source_key, reply.datagram))
                .map_err(|error| format!("DERP handshake reply failed: {error:?}"))?;
            eprintln!("sent {reply_len}-byte WireGuard handshake reply through DERP");
        }
        Inbound::IcmpEcho(request) => {
            if !map
                .packet_filter
                .allows(request.source, request.destination, 1, 0)
            {
                return Ok(());
            }
            let reply = tunnel
                .send_icmp_echo_reply(clock, rng, request, outbound)
                .map_err(|error| format!("ICMP echo reply encryption failed: {error:?}"))?;
            pollster::block_on(client.send(source_key, reply.datagram))
                .map_err(|error| format!("DERP ICMP echo reply failed: {error:?}"))?;
            eprintln!("answered encrypted ICMP echo from mapped peer");
        }
        Inbound::Udp(packet) => {
            // The reusable core exposes the validated datagram to a product
            // service. This host connectivity harness intentionally runs no
            // UDP application, but still enforces control policy first.
            let _allowed = map.packet_filter.allows(
                packet.source,
                packet.destination,
                17,
                packet.destination_port,
            );
        }
        Inbound::Idle => {}
    }
    Ok(())
}

#[derive(Default)]
struct HostBackoff {
    failures: u32,
}

impl HostBackoff {
    fn reset(&mut self) {
        self.failures = 0;
    }

    fn wait(&mut self, stop: &AtomicBool) -> bool {
        self.failures = self.failures.saturating_add(1);
        let failures = u64::from(self.failures);
        let base_ms = failures
            .saturating_mul(failures)
            .saturating_mul(10)
            .min(MAX_RECONNECT_BACKOFF.as_millis() as u64);
        let mut random = [0u8; 2];
        let jitter_per_mille = if getrandom::fill(&mut random).is_ok() {
            500 + u64::from(u16::from_le_bytes(random)) % 1001
        } else {
            1000
        };
        random.zeroize();
        wait_with_stop(
            Duration::from_millis(base_ms.saturating_mul(jitter_per_mille) / 1000),
            stop,
        )
    }
}

fn wait_with_stop(duration: Duration, stop: &AtomicBool) -> bool {
    let mut remaining = duration;
    while !remaining.is_zero() {
        if stop.load(Ordering::Acquire) {
            return false;
        }
        let interval = remaining.min(Duration::from_millis(50));
        thread::sleep(interval);
        remaining = remaining.saturating_sub(interval);
    }
    !stop.load(Ordering::Acquire)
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

struct PingUrl<'a> {
    tls: bool,
    hostname: &'a str,
    authority: &'a str,
    port: u16,
    path: &'a str,
}

fn answer_control_ping(url: &str) -> Result<(), String> {
    let parsed = parse_ping_url(url)?;
    let endpoint = resolve_ipv4(parsed.hostname, parsed.port)?;
    let mut request = [0u8; 512];
    let prefix = b"HEAD ";
    let middle = b" HTTP/1.1\r\nHost: ";
    let suffix = b"\r\nConnection: close\r\n\r\n";
    let length =
        prefix.len() + parsed.path.len() + middle.len() + parsed.authority.len() + suffix.len();
    if length > request.len() {
        return Err("control ping request exceeds fixed buffer".into());
    }
    let mut used = 0usize;
    for bytes in [
        prefix.as_slice(),
        parsed.path.as_bytes(),
        middle.as_slice(),
        parsed.authority.as_bytes(),
        suffix.as_slice(),
    ] {
        request[used..used + bytes.len()].copy_from_slice(bytes);
        used += bytes.len();
    }

    if parsed.tls {
        pollster::block_on(answer_control_ping_tls(
            endpoint,
            parsed.hostname,
            &request[..used],
        ))
    } else {
        answer_control_ping_http(endpoint, &request[..used])
    }
}

fn parse_ping_url(url: &str) -> Result<PingUrl<'_>, String> {
    let (tls, default_port, rest) = parse_ping_scheme(url)?;
    let authority_end = rest.find(['/', '?']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let path = parse_ping_path(rest, authority_end)?;
    let (hostname, port) = parse_ping_authority(authority, default_port)?;
    Ok(PingUrl {
        tls,
        hostname,
        authority,
        port,
        path,
    })
}

fn parse_ping_scheme(url: &str) -> Result<(bool, u16, &str), String> {
    if let Some(rest) = url.strip_prefix("https://") {
        Ok((true, 443, rest))
    } else if let Some(rest) = url.strip_prefix("http://") {
        Ok((false, 80, rest))
    } else {
        Err("control ping URL has an unsupported scheme".into())
    }
}

fn parse_ping_path(rest: &str, authority_end: usize) -> Result<&str, String> {
    let path = if authority_end == rest.len() {
        "/"
    } else if rest.as_bytes()[authority_end] == b'/' {
        &rest[authority_end..]
    } else {
        // HTTP request targets beginning with a query still require `/`.
        return Err("control ping URL query requires an explicit path".into());
    };
    if !path.is_ascii() || path.bytes().any(|byte| byte <= 0x20 || byte == 0x7f) {
        return Err("control ping URL has an invalid request target".into());
    }
    Ok(path)
}

fn parse_ping_authority(authority: &str, default_port: u16) -> Result<(&str, u16), String> {
    let (hostname, port) = match authority.rsplit_once(':') {
        Some((hostname, port)) if port.bytes().all(|b| b.is_ascii_digit()) => {
            let port = port
                .parse::<u16>()
                .map_err(|_| "control ping URL has an invalid port")?;
            if port == 0 {
                return Err("control ping URL has a zero port".into());
            }
            (hostname, port)
        }
        _ => (authority, default_port),
    };
    if !valid_ping_hostname(hostname) {
        return Err("control ping URL has an invalid hostname".into());
    }
    Ok((hostname, port))
}

fn valid_ping_hostname(hostname: &str) -> bool {
    !hostname.is_empty()
        && hostname.len() <= 253
        && hostname
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
}

async fn answer_control_ping_tls(
    endpoint: Endpoint,
    hostname: &str,
    request: &[u8],
) -> Result<(), String> {
    let mut tls = HostTls::new();
    tls.connect_verified(endpoint, hostname)
        .await
        .map_err(|error| format!("verified TLS connect: {error:?}"))?;
    write_tls_all(&mut tls, request).await?;
    read_ping_response_tls(&mut tls).await?;
    tls.close()
        .await
        .map_err(|error| format!("TLS close: {error:?}"))
}

async fn write_tls_all(tls: &mut HostTls, mut data: &[u8]) -> Result<(), String> {
    while !data.is_empty() {
        let written = tls
            .write(data)
            .await
            .map_err(|error| format!("TLS write: {error:?}"))?;
        if written == 0 || written > data.len() {
            return Err("TLS ping write made no progress".into());
        }
        data = &data[written..];
    }
    tls.flush()
        .await
        .map_err(|error| format!("TLS flush: {error:?}"))
}

async fn read_ping_response_tls(tls: &mut HostTls) -> Result<(), String> {
    let mut headers = [0u8; 4096];
    for used in 0..headers.len() {
        let read = tls
            .read(&mut headers[used..used + 1])
            .await
            .map_err(|error| format!("TLS read: {error:?}"))?;
        if read != 1 {
            return Err("control ping TLS response ended before headers".into());
        }
        if used >= 3 && &headers[used - 3..=used] == b"\r\n\r\n" {
            return validate_ping_status(&headers[..=used]);
        }
    }
    Err("control ping TLS response headers exceed fixed buffer".into())
}

fn answer_control_ping_http(endpoint: Endpoint, request: &[u8]) -> Result<(), String> {
    let address = SocketAddr::new(IpAddr::V4(endpoint.address), endpoint.port);
    let mut stream = TcpStream::connect_timeout(&address, CONNECT_TIMEOUT)
        .map_err(|error| format!("HTTP connect: {error}"))?;
    stream
        .set_read_timeout(Some(WRITE_TIMEOUT))
        .map_err(|error| format!("HTTP read timeout: {error}"))?;
    stream
        .set_write_timeout(Some(WRITE_TIMEOUT))
        .map_err(|error| format!("HTTP write timeout: {error}"))?;
    stream
        .write_all(request)
        .map_err(|error| format!("HTTP write: {error}"))?;
    let mut headers = [0u8; 4096];
    for used in 0..headers.len() {
        stream
            .read_exact(&mut headers[used..used + 1])
            .map_err(|error| format!("HTTP read: {error}"))?;
        if used >= 3 && &headers[used - 3..=used] == b"\r\n\r\n" {
            return validate_ping_status(&headers[..=used]);
        }
    }
    Err("control ping HTTP response headers exceed fixed buffer".into())
}

fn validate_ping_status(headers: &[u8]) -> Result<(), String> {
    let line_end = headers
        .windows(2)
        .position(|window| window == b"\r\n")
        .ok_or_else(|| "control ping response has no status line".to_string())?;
    let line = std::str::from_utf8(&headers[..line_end])
        .map_err(|_| "control ping response status is not ASCII")?;
    let code = line
        .split_ascii_whitespace()
        .nth(1)
        .ok_or_else(|| "control ping response has no status code".to_string())?
        .parse::<u16>()
        .map_err(|_| "control ping response has an invalid status code")?;
    if (200..400).contains(&code) {
        Ok(())
    } else {
        Err(format!("control ping response returned status {code}"))
    }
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
        let socket = TcpStream::connect_timeout(&address, CONNECT_TIMEOUT)
            .map_err(|_| TransportError::Connect)?;
        socket
            .set_read_timeout(Some(READ_IDLE_TIMEOUT))
            .map_err(|_| TransportError::Connect)?;
        socket
            .set_write_timeout(Some(WRITE_TIMEOUT))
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

#[cfg(test)]
mod tests {
    use super::parse_ping_url;

    #[test]
    fn ping_url_components_are_borrowed_and_defaults_are_exact() {
        let secure = parse_ping_url("https://control.example/machine/ping?node=1").unwrap();
        assert!(secure.tls);
        assert_eq!(secure.hostname, "control.example");
        assert_eq!(secure.authority, "control.example");
        assert_eq!(secure.port, 443);
        assert_eq!(secure.path, "/machine/ping?node=1");

        let clear = parse_ping_url("http://control.example:8080").unwrap();
        assert!(!clear.tls);
        assert_eq!(clear.hostname, "control.example");
        assert_eq!(clear.authority, "control.example:8080");
        assert_eq!(clear.port, 8080);
        assert_eq!(clear.path, "/");
    }

    #[test]
    fn ping_url_rejects_ambiguous_or_unbounded_authorities() {
        for url in [
            "ftp://control.example/ping",
            "https:///ping",
            "https://user@control.example/ping",
            "https://:443/ping",
            "https://control.example:0/ping",
            "https://control.example:65536/ping",
            "https://control.example?ping=1",
            "https://[2001:db8::1]/ping",
            "https://control.example/space here",
            "https://control.example/tab\there",
            "https://control.example/delete\u{7f}here",
        ] {
            assert!(parse_ping_url(url).is_err(), "accepted {url}");
        }
        let overlong = format!("https://{}/ping", "a".repeat(254));
        assert!(parse_ping_url(&overlong).is_err());

        assert_eq!(
            parse_ping_url("https://localhost/ping").unwrap().hostname,
            "localhost"
        );
        assert_eq!(
            parse_ping_url("https://control-node.example/ping")
                .unwrap()
                .hostname,
            "control-node.example"
        );
    }
}
