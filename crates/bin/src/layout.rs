use std::thread::{Builder, Scope};

use flux::{
    spine::ScopedSpine,
    tile::{Tile, TileConfig, TileStack, stack_runner, tile_runner},
    utils::ThreadNiceness,
};
use silver_application_boundary::ApplicationBoundaryTile;
use silver_beacon_state::BeaconStateTile;
use silver_columns::tile::DataColumnsTile;
use silver_common::SilverSpine;
use silver_control::Controller;
use silver_network::NetworkTile;
use silver_storage::tile::StorageTile;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Network,
    Control,
    State,
    Columns,
    Storage,
    Api,
}

use Kind::*;

fn threads(cores: usize) -> &'static [(&'static str, &'static [Kind])] {
    match cores {
        0 => unreachable!("tile_cores is validated non-empty"),
        // An epoch transition delays every tile.
        1 => &[("Silver", &[Network, Control, State, Columns, Storage, Api])],
        // An epoch transition delays only Storage, which no hot path waits on.
        2 => &[
            ("StateStorage", &[State, Storage]),
            ("NetCtlDcApi", &[Network, Control, Columns, Api]),
        ],
        // DataColumns alone: its KZG batches no longer wait behind the API's
        // `get_blobs` parse.
        3 => &[
            ("StateStorage", &[State, Storage]),
            ("", &[Columns]),
            ("NetCtlApi", &[Network, Control, Api]),
        ],
        // The long turns (BeaconState, DataColumns) and the busiest tile
        // (Network) alone; Controller with DataColumns would stall both under
        // supernode load.
        4 => &[
            ("", &[State]),
            ("", &[Network]),
            ("", &[Columns]),
            ("CtlStApi", &[Control, Storage, Api]),
        ],
        // Control alone: gossip no longer waits behind Storage serving or
        // API encoding, and they no longer wait behind gossip bursts.
        5 => &[
            ("", &[State]),
            ("", &[Network]),
            ("", &[Columns]),
            ("", &[Control]),
            ("StApi", &[Storage, Api]),
        ],
        _ => &[
            ("", &[Control]),
            ("", &[Network]),
            ("", &[State]),
            ("", &[Storage]),
            ("", &[Api]),
            ("", &[Columns]),
        ],
    }
}

pub struct Tiles {
    pub network: NetworkTile,
    pub control: Controller,
    pub beacon_state: BeaconStateTile,
    pub data_columns: DataColumnsTile,
    pub storage: StorageTile,
    pub api: ApplicationBoundaryTile,
}

impl Tiles {
    pub fn attach<'a>(self, cores: &[usize], spine: &mut ScopedSpine<'a, '_, SilverSpine>) {
        let mut network = Some(self.network);
        let mut control = Some(self.control);
        let mut state = Some(self.beacon_state);
        let mut columns = Some(self.data_columns);
        let mut storage = Some(self.storage);
        let mut api = Some(self.api);
        let on = |core| TileConfig::new(core, Some(ThreadNiceness::Highest));

        let mut threads_to_spawn = Vec::new();
        for (&(name, group), &core) in threads(cores.len()).iter().zip(cores) {
            silver_log::info!(core, tiles = ?group, "tile thread");
            let stack = || TileStack::new(name, on(core));
            let thread = match group {
                [Network] => TileThread::tile(take(&mut network), spine, on(core)),
                [Control] => TileThread::tile(take(&mut control), spine, on(core)),
                [State] => TileThread::tile(take(&mut state), spine, on(core)),
                [Columns] => TileThread::tile(take(&mut columns), spine, on(core)),
                [Storage] => TileThread::tile(take(&mut storage), spine, on(core)),
                [Api] => TileThread::tile(take(&mut api), spine, on(core)),
                [Network, Control, State, Columns, Storage, Api] => TileThread::new(
                    name,
                    stack_runner(
                        stack()
                            .add(take(&mut network), spine)
                            .add(take(&mut control), spine)
                            .add(take(&mut state), spine)
                            .add(take(&mut columns), spine)
                            .add(take(&mut storage), spine)
                            .add(take(&mut api), spine),
                        spine,
                    ),
                ),
                [State, Storage] => TileThread::new(
                    name,
                    stack_runner(
                        stack().add(take(&mut state), spine).add(take(&mut storage), spine),
                        spine,
                    ),
                ),
                [Network, Control, Columns, Api] => TileThread::new(
                    name,
                    stack_runner(
                        stack()
                            .add(take(&mut network), spine)
                            .add(take(&mut control), spine)
                            .add(take(&mut columns), spine)
                            .add(take(&mut api), spine),
                        spine,
                    ),
                ),
                [Network, Control, Api] => TileThread::new(
                    name,
                    stack_runner(
                        stack()
                            .add(take(&mut network), spine)
                            .add(take(&mut control), spine)
                            .add(take(&mut api), spine),
                        spine,
                    ),
                ),
                [Control, Storage, Api] => TileThread::new(
                    name,
                    stack_runner(
                        stack()
                            .add(take(&mut control), spine)
                            .add(take(&mut storage), spine)
                            .add(take(&mut api), spine),
                        spine,
                    ),
                ),
                [Storage, Api] => TileThread::new(
                    name,
                    stack_runner(
                        stack().add(take(&mut storage), spine).add(take(&mut api), spine),
                        spine,
                    ),
                ),
                _ => unreachable!("no thread for {group:?}"),
            };
            threads_to_spawn.push(thread);
        }

        assert!(
            network.is_none() &&
                control.is_none() &&
                state.is_none() &&
                columns.is_none() &&
                storage.is_none() &&
                api.is_none(),
            "the {}-core layout leaves a tile out",
            cores.len()
        );

        for thread in threads_to_spawn {
            thread.spawn(spine.scope);
        }
    }
}

/// A tile thread whose tiles have subscribed but not yet run.
struct TileThread<'a> {
    name: String,
    run: Box<dyn FnOnce() + Send + 'a>,
}

impl<'a> TileThread<'a> {
    fn new(name: &str, run: impl FnOnce() + Send + 'a) -> Self {
        Self { name: name.to_owned(), run: Box::new(run) }
    }

    fn tile<T: Tile<SilverSpine> + 'a>(
        tile: T,
        spine: &mut ScopedSpine<'a, '_, SilverSpine>,
        config: TileConfig,
    ) -> Self {
        let name = tile.name();
        Self::new(name.as_str(), tile_runner(tile, spine, config))
    }

    fn spawn<'b>(self, scope: &'a Scope<'a, 'b>) {
        Builder::new().name(self.name).spawn_scoped(scope, self.run).expect("spawn tile thread");
    }
}

fn take<T>(tile: &mut Option<T>) -> T {
    tile.take().expect("a layout places a tile twice")
}

const TILE_COUNT: usize = 6;

#[derive(Debug)]
pub struct CpuSet(Vec<usize>);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BackgroundCore {
    pub core: usize,
    pub shares_tiles: bool,
}

impl BackgroundCore {
    /// `configured`, else Storage's core.
    pub fn new(tile_cores: &[usize], configured: Option<usize>) -> Self {
        let core = configured.unwrap_or_else(|| storage_core(tile_cores));
        let used = &tile_cores[..threads(tile_cores.len()).len()];
        Self { core, shares_tiles: used.contains(&core) }
    }
}

impl CpuSet {
    pub fn of_process() -> Result<Self, String> {
        let cores =
            flux::core_affinity::get_core_ids().ok_or("cannot read the process's CPU set")?;
        let mut cores: Vec<_> = cores.into_iter().map(|core| core.id).collect();
        cores.sort_unstable();
        if cores.is_empty() {
            return Err("the process's CPU set is empty".into());
        }
        Ok(Self(cores))
    }

    /// `configured`, else up to one core per tile from this set. With cores to
    /// spare, the set's first is left out: the kernel and IRQs tend to land
    /// there.
    pub fn tile_cores<'a>(&'a self, configured: Option<&'a [usize]>) -> &'a [usize] {
        configured.unwrap_or_else(|| {
            let skip = usize::from(self.0.len() > TILE_COUNT);
            &self.0[skip..(skip + TILE_COUNT).min(self.0.len())]
        })
    }

    pub fn check(&self, cores: impl IntoIterator<Item = usize>) -> Result<(), String> {
        match cores.into_iter().find(|core| !self.0.contains(core)) {
            Some(core) => Err(format!("core {core} is outside the CPU set {:?}", self.0)),
            None => Ok(()),
        }
    }
}

fn storage_core(cores: &[usize]) -> usize {
    let thread = threads(cores.len())
        .iter()
        .position(|(_, group)| group.contains(&Storage))
        .expect("every layout places Storage");
    cores[thread]
}
