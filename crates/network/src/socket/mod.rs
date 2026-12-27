#[cfg(target_os = "linux")]
#[path = "linux.rs"]
mod udp;
#[cfg(not(target_os = "linux"))]
#[path = "portable.rs"]
mod udp;

use std::{
    io::Error,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6},
};

use flux_profiler::timed;
use fxhash::FxHasher;
use mio::{Interest, Poll, Token, net::UdpSocket};
use quinn_proto::Transmit;
use silver_common::WitherFilter;
pub(crate) use udp::{RX_BATCH_MAX, RX_BUF_SIZE, RxBatch, TxBatch};

pub(crate) const MAX_GSO_SEGMENTS: usize = 10;

pub struct Socket {
    socket: UdpSocket,
    token: Token,
    rx_batch: RxBatch,
    tx_batch: TxBatch,
    blocked: bool,
    rx_pending: bool,
    scratch_buffer: Vec<u8>,
    banned_ips: WitherFilter<IpAddr, FxHasher, 1024>,
}

impl Socket {
    pub(crate) fn new(addr: SocketAddr, poll: &Poll, token: Token) -> Result<Self, Error> {
        silver_log::debug!("bind to: {addr:?}");
        let bind_addr = match addr {
            SocketAddr::V4(v4) => {
                let ip = if v4.ip().is_unspecified() {
                    Ipv6Addr::UNSPECIFIED
                } else {
                    v4.ip().to_ipv6_mapped()
                };
                SocketAddr::V6(SocketAddrV6::new(ip, v4.port(), 0, 0))
            }
            SocketAddr::V6(v6) => SocketAddr::V6(v6),
        };

        let domain =
            if bind_addr.is_ipv6() { socket2::Domain::IPV6 } else { socket2::Domain::IPV4 };
        let socket2 =
            socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
        if bind_addr.is_ipv6() {
            socket2.set_only_v6(false)?;
        }
        socket2.set_recv_buffer_size(32 * 1024 * 1024)?;
        socket2.set_send_buffer_size(32 * 1024 * 1024)?;
        socket2.bind(&bind_addr.into())?;
        socket2.set_nonblocking(true)?;

        let std_socket: std::net::UdpSocket = socket2.into();
        let mut socket = UdpSocket::from_std(std_socket);
        poll.registry().register(&mut socket, token, Interest::READABLE)?;

        Ok(Self {
            socket,
            token,
            rx_batch: RxBatch::new(),
            tx_batch: TxBatch::new(),
            blocked: false,
            rx_pending: false,
            scratch_buffer: vec![0u8; RX_BUF_SIZE],
            banned_ips: WitherFilter::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
        })
    }

    fn re_register(&mut self, poll: &Poll, interest: Interest) -> Result<(), Error> {
        poll.registry().reregister(&mut self.socket, self.token, interest)
    }

    /// Returns true if writable value was changed
    fn set_blocked(&mut self, blocked: bool, poll: &Poll) -> Result<bool, Error> {
        if self.blocked != blocked {
            self.blocked = blocked;
            let interest =
                if blocked { Interest::READABLE | Interest::WRITABLE } else { Interest::READABLE };
            self.re_register(poll, interest)?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    pub(crate) fn is_blocked(&self) -> bool {
        self.blocked
    }

    pub(crate) fn flush(&mut self, poll: &Poll) -> bool {
        if !self.tx_batch.entries.is_empty() {
            if self.tx_batch.flush(&self.socket) {
                self.tx_batch.clear();
                let _ = self.set_blocked(false, poll);
                true
            } else {
                let _ = self.set_blocked(true, poll);
                false
            }
        } else {
            true
        }
    }

    pub(crate) fn send<F>(&mut self, poll: &Poll, mut f: F) -> bool
    where
        F: FnMut(&mut Vec<u8>) -> Option<Transmit>,
    {
        let buf_idx = self.tx_batch.entries.len();
        if buf_idx >= self.tx_batch.bufs.len() {
            return false;
        }
        self.tx_batch.bufs[buf_idx].clear();

        let Some(tx) = f(&mut self.tx_batch.bufs[buf_idx]) else {
            return false;
        };

        self.tx_batch.commit(&tx);

        if self.tx_batch.is_full() {
            if !self.tx_batch.flush(&self.socket) {
                let _ = self.set_blocked(true, poll);
                return false;
            }
            self.tx_batch.clear();
        }
        true
    }

    #[timed]
    pub(crate) fn recv<F>(&mut self, max_batches: usize, mut f: F)
    where
        F: FnMut(bytes::BytesMut, SocketAddr, &mut Vec<u8>, &UdpSocket) -> bool,
    {
        self.rx_pending = false;
        for _ in 0..max_batches {
            let n = self.rx_batch.recv(&self.socket);
            if n == 0 {
                return;
            }

            self.deliver_batch(n, &mut f);

            if n < RX_BATCH_MAX {
                return;
            }
        }
        // Readiness is edge-triggered: it will not fire again for datagrams
        // left queued.
        self.rx_pending = true;
    }

    fn deliver_batch<F>(&mut self, n: usize, f: &mut F)
    where
        F: FnMut(bytes::BytesMut, SocketAddr, &mut Vec<u8>, &UdpSocket) -> bool,
    {
        for i in 0..n {
            let (data, remote) = self.rx_batch.take(i);

            if remote.port() != 0 && !self.banned_ips.contains(&remote.ip()) {
                self.scratch_buffer.clear();
                f(data, remote, &mut self.scratch_buffer, &self.socket);
            }
        }
    }

    pub(crate) fn rx_pending(&self) -> bool {
        self.rx_pending
    }

    pub(crate) fn ban(&mut self, ip: IpAddr) {
        self.banned_ips.insert(ip);
    }

    pub(crate) fn unban(&mut self, ip: IpAddr) {
        self.banned_ips.remove(&ip);
    }
}

#[cfg(test)]
mod tests {
    use std::net::UdpSocket as StdUdpSocket;

    use super::*;

    #[test]
    fn bounded_recv_flags_datagrams_left_queued() {
        let poll = Poll::new().unwrap();
        let mut socket = Socket::new("127.0.0.1:0".parse().unwrap(), &poll, Token(0)).unwrap();
        let port = socket.socket.local_addr().unwrap().port();
        let sender = StdUdpSocket::bind("127.0.0.1:0").unwrap();
        let sent = 2 * RX_BATCH_MAX + 7;
        for _ in 0..sent {
            sender.send_to(&[0u8; 32], ("127.0.0.1", port)).unwrap();
        }

        let mut received = 0;
        socket.recv(1, |_, _, _, _| {
            received += 1;
            true
        });
        assert_eq!(received, RX_BATCH_MAX);
        assert!(socket.rx_pending());

        socket.recv(usize::MAX, |_, _, _, _| {
            received += 1;
            true
        });
        assert_eq!(received, sent);
        assert!(!socket.rx_pending());
    }

    #[test]
    fn datagrams_from_port_zero_are_dropped() {
        let poll = Poll::new().unwrap();
        let mut socket = Socket::new("127.0.0.1:0".parse().unwrap(), &poll, Token(0)).unwrap();
        let port = socket.socket.local_addr().unwrap().port();
        let sender = StdUdpSocket::bind("127.0.0.1:0").unwrap();
        let remotes: [SocketAddr; 4] = ["127.0.0.1:0", "127.0.0.1:40000", "[::1]:0", "[::1]:40000"]
            .map(|a| a.parse().unwrap());
        for i in 0..remotes.len() {
            sender.send_to(&[i as u8], ("127.0.0.1", port)).unwrap();
        }

        assert_eq!(socket.rx_batch.recv(&socket.socket), remotes.len());
        for (i, remote) in remotes.into_iter().enumerate() {
            socket.rx_batch.set_remote(i, remote);
        }
        let mut delivered = Vec::new();
        socket.deliver_batch(remotes.len(), &mut |data, remote, _, _| {
            delivered.push((data[0], remote));
            true
        });

        assert_eq!(delivered, [(1, remotes[1]), (3, remotes[3])]);
    }
}
