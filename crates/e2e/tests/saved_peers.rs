use flux::tile::Tile;
use silver_common::{Enr, Keypair, PeerEvent, test_util::ShmemDir};
use silver_e2e::{PublisherStack, keypair_from_seed};

#[test]
fn saved_peers_reach_admission_in_one_pass_without_discovery_probes() {
    let dir = ShmemDir::new().unwrap();
    let bind = "127.0.0.1:0".parse().unwrap();
    let mut stack =
        PublisherStack::new(dir.path(), "saved_peers", bind, bind, keypair_from_seed(1)).unwrap();
    stack.injector_adapter.subscribe_broadcast::<PeerEvent>();

    // More than the 256 discovery candidates. No UDP address is available
    // for a probe. Stop before driving any outbound QUIC dials.
    let mut saved = Vec::new();
    for i in 1..=300u16 {
        let mut bytes = [0; 32];
        bytes[30..].copy_from_slice(&i.to_be_bytes());
        let key = Keypair::from_secret(&bytes).unwrap();
        let enr = Enr::builder()
            .ip4([1, 1, 1, 1].into())
            .quic4(9000 + i)
            .eth2([0; 16])
            .build(key.secret_key())
            .unwrap();
        saved.push(enr);
        stack.injector_adapter.produce(PeerEvent::DiscNodeReload { enr });
    }
    stack.controller.loop_body(&mut stack.controller_adapter);
    stack.network.loop_body(&mut stack.network_adapter);

    let mut restored = Vec::new();
    stack.injector_adapter.consume(|event: PeerEvent, _| {
        if let PeerEvent::DiscNodeFound { enr, dial_addr } = event {
            assert_eq!(dial_addr, enr.quic4_socket());
            restored.push(enr);
        }
    });
    assert_eq!(restored.len(), saved.len());
    for (actual, expected) in restored.iter().zip(saved) {
        assert_eq!(*actual, expected);
    }
}
