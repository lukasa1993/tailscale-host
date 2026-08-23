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
    let mut tunnel_a = FixedPeerTunnel::new(&key_a.node, address_a, key_b.node.public(), address_b)
        .map_err(|_| "tunnel A setup failed")?;
    let mut tunnel_b = FixedPeerTunnel::new(&key_b.node, address_b, key_a.node.public(), address_a)
        .map_err(|_| "tunnel B setup failed")?;
    let clock = HostClock::new();
    let mut a_out = [0u8; WIREGUARD_BUFFER_SIZE];
    let mut b_out = [0u8; WIREGUARD_BUFFER_SIZE];

    let initiation_len = tunnel_a
        .send_udp(&clock, &mut rng_a, 40000, 7, b"host fixture", &mut a_out)
        .map_err(|_| "handshake initiation failed")?
        .datagram
        .len();
    let response_len = match tunnel_b
        .receive(
            &clock,
            &mut rng_b,
            false,
            &a_out[..initiation_len],
            &mut b_out,
        )
        .map_err(|_| "handshake response failed")?
    {
        Inbound::Reply(reply) => reply.datagram.len(),
        _ => return Err("expected a handshake response"),
    };
    match tunnel_a
        .receive(
            &clock,
            &mut rng_a,
            false,
            &b_out[..response_len],
            &mut a_out,
        )
        .map_err(|_| "handshake completion failed")?
    {
        Inbound::Idle => {}
        _ => return Err("expected handshake completion"),
    }
    let encrypted_len = tunnel_a
        .flush_pending(&clock, &mut rng_a, &mut a_out)
        .map_err(|_| "packet encryption failed")?
        .ok_or("packet was not pending")?
        .datagram
        .len();
    match tunnel_b
        .receive(
            &clock,
            &mut rng_b,
            false,
            &a_out[..encrypted_len],
            &mut b_out,
        )
        .map_err(|_| "packet decryption failed")?
    {
        Inbound::Udp(packet)
            if packet.source == address_a
                && packet.destination == address_b
                && packet.destination_port == 7
                && packet.payload == b"host fixture" =>
        {
            Ok(())
        }
        _ => Err("decrypted UDP packet did not match"),
    }
}

fn main() {
    if let Ok(auth_key) = std::env::var("TAILSCALE_AUTH_KEY") {
        #[cfg(feature = "live")]
        {
            let auth_key = zeroize::Zeroizing::new(auth_key);
            match live::run(auth_key.as_str()) {
                Ok(result) => {
                    println!(
                        "live Tailscale connection passed: address={}, peers={}, DERP={} (region {}, home {})",
                        result.local_ipv4,
                        result.peer_count,
                        result.derp_hostname,
                        result.derp_region,
                        result.home_derp_region
                    );
                    return;
                }
                Err(error) => {
                    eprintln!("live Tailscale connection failed: {error}");
                    std::process::exit(1);
                }
            }
        }
        #[cfg(not(feature = "live"))]
        {
            let _ = zeroize::Zeroizing::new(auth_key);
            eprintln!("TAILSCALE_AUTH_KEY is set; rerun with `cargo run --features live`");
            std::process::exit(2);
        }
    }

    if let Err(error) = run_fixture() {
        eprintln!("tailscale-host fixture failed: {error}");
        std::process::exit(1);
    }
    println!(
        "experimental Tailscale fixture passed; FixedPeerTunnel={} bytes",
        size_of::<FixedPeerTunnel>()
    );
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
}
