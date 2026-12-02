use flux::{
    spine::ScopedSpine,
    tile::{TileConfig, TileStack, attach_stack, attach_tile},
    utils::ThreadNiceness,
};
use silver_application_boundary::ApplicationBoundaryTile;
use silver_beacon_state::BeaconStateTile;
use silver_columns::tile::DataColumnsTile;
use silver_common::SilverSpine;
use silver_control::Controller;
use silver_network::NetworkTile;
use silver_storage::tile::StorageTile;

pub struct Tiles {
    pub network: NetworkTile,
    pub control: Controller,
    pub beacon_state: BeaconStateTile,
    pub data_columns: DataColumnsTile,
    pub storage: StorageTile,
    pub api: ApplicationBoundaryTile,
}

impl Tiles {
    pub fn attach(self, cores: &[usize], spine: &mut ScopedSpine<'_, '_, SilverSpine>) {
        let Self { network, control, beacon_state, data_columns, storage, api } = self;
        let on = |core| TileConfig::new(core, Some(ThreadNiceness::Highest));
        match *cores {
            [] => unreachable!("tile_cores is validated non-empty"),
            // An epoch transition delays every tile.
            [single_core] => attach_stack(
                TileStack::new("Silver", on(single_core))
                    .add(network, spine)
                    .add(control, spine)
                    .add(beacon_state, spine)
                    .add(data_columns, spine)
                    .add(storage, spine)
                    .add(api, spine),
                spine,
            ),
            // An epoch transition delays only Storage, which no hot path waits on.
            [state, rest] => {
                attach_stack(
                    TileStack::new("StateStorage", on(state))
                        .add(beacon_state, spine)
                        .add(storage, spine),
                    spine,
                );
                attach_stack(
                    TileStack::new("NetCtlDcApi", on(rest))
                        .add(network, spine)
                        .add(control, spine)
                        .add(data_columns, spine)
                        .add(api, spine),
                    spine,
                );
            }
            // DataColumns alone: its KZG batches no longer wait behind the
            // API's `get_blobs` parse.
            [state, columns, rest] => {
                attach_stack(
                    TileStack::new("StateStorage", on(state))
                        .add(beacon_state, spine)
                        .add(storage, spine),
                    spine,
                );
                attach_tile(data_columns, spine, on(columns));
                attach_stack(
                    TileStack::new("NetCtlApi", on(rest))
                        .add(network, spine)
                        .add(control, spine)
                        .add(api, spine),
                    spine,
                );
            }
            // The long turns (BeaconState, DataColumns) and the busiest tile
            // (Network) alone; Controller with DataColumns would stall both
            // under supernode load.
            [state, net, columns, rest] => {
                attach_tile(beacon_state, spine, on(state));
                attach_tile(network, spine, on(net));
                attach_tile(data_columns, spine, on(columns));
                attach_stack(
                    TileStack::new("CtlStApi", on(rest))
                        .add(control, spine)
                        .add(storage, spine)
                        .add(api, spine),
                    spine,
                );
            }
            // Controller alone: gossip no longer waits behind Storage serving
            // or API encoding, and they no longer wait behind gossip bursts.
            // Storage answers the API's block requests in the same turn.
            [state, net, columns, ctl, rest] => {
                attach_tile(beacon_state, spine, on(state));
                attach_tile(network, spine, on(net));
                attach_tile(data_columns, spine, on(columns));
                attach_tile(control, spine, on(ctl));
                attach_stack(
                    TileStack::new("StApi", on(rest)).add(storage, spine).add(api, spine),
                    spine,
                );
            }
            [ctl, net, state, st, boundary, columns, ..] => {
                attach_tile(control, spine, on(ctl));
                attach_tile(network, spine, on(net));
                attach_tile(beacon_state, spine, on(state));
                attach_tile(storage, spine, on(st));
                attach_tile(api, spine, on(boundary));
                attach_tile(data_columns, spine, on(columns));
            }
        }
    }
}
