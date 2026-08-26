#![forbid(unsafe_code)]

#[cfg(feature = "live")]
mod live;

use std::convert::Infallible;
use std::net::Ipv4Addr;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use tailscale_embassy_core::tunnel::{FixedPeerTunnel, Inbound, WIREGUARD_BUFFER_SIZE};
use tailscale_embassy_core::{Clock, KeySet, Rng, RngError, Storage, Timestamp};

struct HostRng;

impl Rng for HostRng {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RngError> {
        getrandom::fill(out).map_err(|_| RngError)
    }
}

#[derive(Default)]
struct MemoryStorage(Option<KeySet>);

impl Storage for MemoryStorage {
    type Error = Infallible;

    async fn load_keys(&mut self) -> Result<Option<KeySet>, Self::Error> {
        Ok(self.0.clone())
    }

    async fn store_keys(&mut self, keys: &KeySet) -> Result<(), Self::Error> {
        self.0 = Some(keys.clone());
        Ok(())
    }
}

struct HostClock {
    boot: Instant,
}

impl HostClock {
    fn new() -> Self {
        Self {
            boot: Instant::now(),
        }
    }
}

impl Clock for HostClock {
    fn now(&self) -> Timestamp {
        let monotonic_nanos = self.boot.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64;
        let unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("host clock must be after the Unix epoch");
        Timestamp {
            monotonic_nanos,
            unix_seconds: unix.as_secs(),
            unix_nanos: unix.subsec_nanos(),
        }
    }
}

fn run_fixture() -> Result<(), &'static str> {
    Fixture::new()?.run()
}

struct Fixture {
    address_a: Ipv4Addr,
    address_b: Ipv4Addr,
    tunnel_a: FixedPeerTunnel,
    tunnel_b: FixedPeerTunnel,
    clock: HostClock,
    rng_a: HostRng,
    rng_b: HostRng,
    a_out: [u8; WIREGUARD_BUFFER_SIZE],
    b_out: [u8; WIREGUARD_BUFFER_SIZE],
}

impl Fixture {
    fn new() -> Result<Self, &'static str> {
        let mut storage_a = MemoryStorage::default();
        let mut storage_b = MemoryStorage::default();
        let mut rng_a = HostRng;
        let mut rng_b = HostRng;
        let key_a = pollster::block_on(KeySet::load_or_generate(&mut storage_a, &mut rng_a))
            .map_err(|_| "key A lifecycle failed")?;
        let key_b = pollster::block_on(KeySet::load_or_generate(&mut storage_b, &mut rng_b))
            .map_err(|_| "key B lifecycle failed")?;

        let address_a = Ipv4Addr::new(100, 64, 0, 1);
        let address_b = Ipv4Addr::new(100, 64, 0, 2);
        let tunnel_a = FixedPeerTunnel::new(&key_a.node, address_a, key_b.node.public(), address_b)
            .map_err(|_| "tunnel A setup failed")?;
        let tunnel_b = FixedPeerTunnel::new(&key_b.node, address_b, key_a.node.public(), address_a)
            .map_err(|_| "tunnel B setup failed")?;
        Ok(Self {
            address_a,
            address_b,
            tunnel_a,
            tunnel_b,
            clock: HostClock::new(),
            rng_a,
            rng_b,
            a_out: [0; WIREGUARD_BUFFER_SIZE],
            b_out: [0; WIREGUARD_BUFFER_SIZE],
        })
    }

    fn run(mut self) -> Result<(), &'static str> {
        let initiation_len = self.initiate()?;
        let response_len = self.respond(initiation_len)?;
        self.complete(response_len)?;
        let encrypted_len = self.encrypt_pending()?;
        self.decrypt_and_validate(encrypted_len)
    }

    fn initiate(&mut self) -> Result<usize, &'static str> {
        self.tunnel_a
            .send_udp(
                &self.clock,
                &mut self.rng_a,
                40000,
                7,
                b"host fixture",
                &mut self.a_out,
            )
            .map(|outbound| outbound.datagram.len())
            .map_err(|_| "handshake initiation failed")
    }

    fn respond(&mut self, initiation_len: usize) -> Result<usize, &'static str> {
        match receive_fixture_datagram(
            &mut self.tunnel_b,
            &self.clock,
            &mut self.rng_b,
            &self.a_out[..initiation_len],
            &mut self.b_out,
            "handshake response failed",
        )? {
            Inbound::Reply(reply) => Ok(reply.datagram.len()),
            _ => Err("expected a handshake response"),
        }
    }

    fn complete(&mut self, response_len: usize) -> Result<(), &'static str> {
        match receive_fixture_datagram(
            &mut self.tunnel_a,
            &self.clock,
            &mut self.rng_a,
            &self.b_out[..response_len],
            &mut self.a_out,
            "handshake completion failed",
        )? {
            Inbound::Idle => Ok(()),
            _ => Err("expected handshake completion"),
        }
    }

    fn encrypt_pending(&mut self) -> Result<usize, &'static str> {
        self.tunnel_a
            .flush_pending(&self.clock, &mut self.rng_a, &mut self.a_out)
            .map_err(|_| "packet encryption failed")?
            .ok_or("packet was not pending")
            .map(|outbound| outbound.datagram.len())
    }

    fn decrypt_and_validate(&mut self, encrypted_len: usize) -> Result<(), &'static str> {
        match receive_fixture_datagram(
            &mut self.tunnel_b,
            &self.clock,
            &mut self.rng_b,
            &self.a_out[..encrypted_len],
            &mut self.b_out,
            "packet decryption failed",
        )? {
            Inbound::Udp(packet) => fixture_packet_matches(
                packet.source,
                packet.destination,
                packet.destination_port,
                packet.payload,
                self.address_a,
                self.address_b,
            )
            .then_some(())
            .ok_or("decrypted UDP packet did not match"),
            _ => Err("decrypted UDP packet did not match"),
        }
    }
}

fn receive_fixture_datagram<'a>(
    tunnel: &mut FixedPeerTunnel,
    clock: &HostClock,
    rng: &mut HostRng,
    input: &[u8],
    output: &'a mut [u8],
    error: &'static str,
) -> Result<Inbound<'a>, &'static str> {
    tunnel
        .receive(clock, rng, bool::default(), input, output)
        .map_err(|_| error)
}

fn fixture_packet_matches(
    source: Ipv4Addr,
    destination: Ipv4Addr,
    destination_port: u16,
    payload: &[u8],
    expected_source: Ipv4Addr,
    expected_destination: Ipv4Addr,
) -> bool {
    [
        source == expected_source,
        destination == expected_destination,
        destination_port == 7,
        payload == b"host fixture",
    ]
    .into_iter()
    .all(core::convert::identity)
}

fn main() {
    let auth_key = std::env::var("TAILSCALE_AUTH_KEY").ok();
    std::process::exit(application_exit_code(auth_key));
}

fn application_exit_code(auth_key: Option<String>) -> i32 {
    if let Some(auth_key) = auth_key {
        #[cfg(feature = "live")]
        return run_live_auth(auth_key);
        #[cfg(not(feature = "live"))]
        return report_disabled_live_auth(auth_key);
    }

    run_default_fixture()
}

#[cfg(feature = "live")]
fn run_live_auth(auth_key: String) -> i32 {
    let auth_key = zeroize::Zeroizing::new(auth_key);
    live::run(auth_key.as_str())
        .map(report_live_success)
        .unwrap_or_else(report_live_error)
}

#[cfg(feature = "live")]
fn report_live_success(result: live::LiveResult) -> i32 {
    println!(
        "live Tailscale connection passed: address={}, peers={}, DERP={} (region {}, home {})",
        result.local_ipv4,
        result.peer_count,
        result.derp_hostname,
        result.derp_region,
        result.home_derp_region
    );
    0
}

#[cfg(feature = "live")]
fn report_live_error(error: String) -> i32 {
    eprintln!("live Tailscale connection failed: {error}");
    1
}

#[cfg(not(feature = "live"))]
fn report_disabled_live_auth(auth_key: String) -> i32 {
    let _ = zeroize::Zeroizing::new(auth_key);
    eprintln!("TAILSCALE_AUTH_KEY is set; rerun with `cargo run --features live`");
    2
}

fn run_default_fixture() -> i32 {
    if let Err(error) = run_fixture() {
        eprintln!("tailscale-host fixture failed: {error}");
        return 1;
    }
    println!(
        "experimental Tailscale fixture passed; FixedPeerTunnel={} bytes",
        size_of::<FixedPeerTunnel>()
    );
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn storage_and_encrypted_udp_fixture() {
        run_fixture().unwrap();
    }

    #[test]
    fn stored_identity_is_reused() {
        let mut storage = MemoryStorage::default();
        let mut rng = HostRng;
        let first = pollster::block_on(KeySet::load_or_generate(&mut storage, &mut rng)).unwrap();
        let second = pollster::block_on(KeySet::load_or_generate(&mut storage, &mut rng)).unwrap();
        assert_eq!(first.machine.public(), second.machine.public());
        assert_eq!(first.node.public(), second.node.public());
    }

    #[test]
    fn fixture_packet_validation_rejects_each_mismatched_field() {
        let source = Ipv4Addr::new(100, 64, 0, 1);
        let destination = Ipv4Addr::new(100, 64, 0, 2);
        assert!(fixture_packet_matches(
            source,
            destination,
            7,
            b"host fixture",
            source,
            destination,
        ));
        assert!(!fixture_packet_matches(
            Ipv4Addr::UNSPECIFIED,
            destination,
            7,
            b"host fixture",
            source,
            destination,
        ));
        assert!(!fixture_packet_matches(
            source,
            Ipv4Addr::UNSPECIFIED,
            7,
            b"host fixture",
            source,
            destination,
        ));
        assert!(!fixture_packet_matches(
            source,
            destination,
            8,
            b"host fixture",
            source,
            destination,
        ));
        assert!(!fixture_packet_matches(
            source,
            destination,
            7,
            b"wrong",
            source,
            destination,
        ));
    }

    #[test]
    fn default_cli_mode_runs_fixture_and_live_mode_requires_the_feature() {
        assert_eq!(application_exit_code(None), 0);
        #[cfg(not(feature = "live"))]
        assert_eq!(application_exit_code(Some("test-auth-key".into())), 2);
    }
}
