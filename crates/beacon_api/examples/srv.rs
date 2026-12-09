use std::time::Duration;

use silver_beacon_api::BeaconApi;
use silver_beacon_state_data::{BeaconStateOwner, SpecConfig};
use silver_common::{
    ClientVersion, Enr, Identify, Keypair, TCache, TCacheId, TCacheProducer, TCacheTable,
};
use silver_httpcore::{Bind, Readiness, TokenRange};

fn main() {
    let arg = std::env::args().nth(1).unwrap_or_else(|| "0.0.0.0:5051".into());
    let binds = arg.split(',').map(Bind::parse).collect::<Vec<_>>();
    let keypair = Keypair::from_secret(&[1u8; 32]).unwrap();
    let local_enr = Enr::empty(keypair.secret_key()).unwrap();
    let state = BeaconStateOwner::published_empty_test(0).reader();

    let tcaches = TCacheTable::from_iter(
        [
            TCacheId::ControlProcessing,
            TCacheId::NetworkProcessing,
            TCacheId::ControlSlot,
            TCacheId::StorageDelivery,
            TCacheId::BeaconStateHandoff,
            TCacheId::RpcColumns,
        ]
        .map(|id| TCache::producer(id, 1 << 12).cache_ref()),
    );

    let mut readiness = Readiness::new(1024);
    let mut api = BeaconApi::new(
        readiness.registry(),
        TokenRange::whole(),
        &binds,
        &[],
        64,
        Duration::from_secs(75),
        &keypair,
        local_enr,
        &Identify::default(),
        &SpecConfig::mainnet(),
        state,
        false,
        tcaches,
        ClientVersion::silver(""),
    );
    api.open_tcaches().unwrap();
    let mut submissions = TCache::producer(TCacheId::BoundaryProcessing, 1 << 12);
    println!("serving on {:?}", api.local_addrs());
    loop {
        readiness.wait(Duration::ZERO);
        api.pump(
            readiness.events(),
            &mut submissions,
            &mut |_| {},
            &mut |_, _, _| {},
            &mut |_, _| {},
        );
        std::thread::sleep(Duration::from_millis(1));
    }
}
