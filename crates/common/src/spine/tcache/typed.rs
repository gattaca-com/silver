//! Static routes for spine reads. See [`super::routes`] for the wiring.
//!
//! Only the cache and the *current* emitter travel with a descriptor. Once
//! pinned, the owning reader determines who can forward it next.
//!
//! A missing consumer fails at the call to acquire.
//! ```compile_fail,E0277
//! use silver_common::{routes::{Backfill, ControlProcessing}, typed::{Read, Reader}};
//! fn wrong(reader: &mut Reader<Backfill>, read: Read<ControlProcessing>) {
//!     reader.acquire(read);
//! }
//! ```
//! Every member of a set needs a consumer. Engine can accept live payloads,
//! but a persisted block may also be in BoundaryProcessing.
//! ```compile_fail,E0277
//! use silver_common::{routes::{BlockRead, Engine}, typed::Reader};
//! fn wrong(reader: &mut Reader<Engine>, read: BlockRead) {
//!     reader.acquire(read);
//! }
//! ```
//! Opening the cache alone does not authorize another reader's stamp.
//! ```compile_fail,E0277
//! use silver_common::{routes::{Backfill, Columns, RpcColumns}, typed::{Read, Reader}};
//! fn wrong(reader: &mut Reader<Backfill>, read: Read<RpcColumns, Columns>) {
//!     reader.acquire(read);
//! }
//! ```
//! A sink cannot forward a pin.
//! ```compile_fail,E0277
//! use silver_common::{routes::{Backfill, RpcColumns}, typed::Pin};
//! fn wrong(pin: Pin<RpcColumns, Backfill>) { pin.to_read(); }
//! ```

use std::marker::PhantomData;

use flux::{
    timing::Nanos,
    type_hash::{TypeHash, hash_u64},
};

use super::{
    AcquiredRead, Error, PRODUCER_EMITTER, TCacheId, TCacheRead, TCacheReader, TCacheTable,
};

/// A single ring or a closed set of rings.
pub trait CacheSet {
    fn contains(id: TCacheId) -> bool;
}

pub trait Cache: CacheSet {
    const ID: TCacheId;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, flux::type_hash_derive::TypeHash)]
pub struct Producer;

/// A spine descriptor. The markers occupy no space in the queue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(transparent)]
pub struct Read<C, E = Producer>(TCacheRead, PhantomData<(C, E)>);

impl<C: TypeHash, E: TypeHash> TypeHash for Read<C, E> {
    const TYPE_HASH: u64 = hash_u64(TCacheRead::TYPE_HASH, hash_u64(C::TYPE_HASH, E::TYPE_HASH));
}

impl<C: Cache> Read<C> {
    /// Boundary for producers selected at runtime. A forwarded descriptor
    /// cannot be relabelled as a producer stamp.
    #[inline]
    pub fn produced(read: TCacheRead) -> Self {
        assert_eq!(read.id, C::ID);
        assert_eq!(read.emitter, PRODUCER_EMITTER, "forwarded descriptor at producer");
        Self(read, PhantomData)
    }
}

impl<C, E> Read<C, E> {
    pub fn id(&self) -> TCacheId {
        self.0.id()
    }

    pub fn seq(&self) -> u64 {
        self.0.seq()
    }

    /// Read locally retained data through its producer, without a new pin.
    pub fn read_buffer<'a>(
        &self,
        producer: &'a impl super::TCacheProducer,
    ) -> Result<&'a [u8], Error> {
        producer.read_buffer(self.0)
    }

    /// For legacy message fields that still use a runtime discriminator.
    pub fn into_untyped(self) -> TCacheRead {
        self.0
    }
}

pub trait Accepts<C, E> {}
pub trait Forwards<C> {}
pub trait Emitter {
    const TILE: super::TileId;
}

pub(super) fn emitter<C, R: Emitter + Forwards<C>>() -> super::TileId {
    R::TILE
}

/// The pin owns the original acquisition, including its release on drop.
#[derive(Clone, Debug)]
#[repr(transparent)]
pub struct Pin<C, R>(AcquiredRead, PhantomData<(C, R)>);

impl<C, R> AsRef<AcquiredRead> for Pin<C, R> {
    fn as_ref(&self) -> &AcquiredRead {
        &self.0
    }
}

impl<C, R> Pin<C, R> {
    #[inline]
    pub fn to_read(&self) -> Read<C, R>
    where
        R: Forwards<C>,
    {
        Read(self.0.to_read(), PhantomData)
    }

    pub fn try_narrow<S: CacheSet>(self) -> Result<Pin<S, R>, Self>
    where
        Self: From<Pin<S, R>>,
    {
        if S::contains(self.0.id()) { Ok(Pin(self.0, PhantomData)) } else { Err(self) }
    }

    /// Narrow a mixed queue at a branch that handles only a subset. In
    /// particular, replayed data must never be forwarded to the engine.
    pub fn try_to_read<S: CacheSet>(&self) -> Option<Read<S, R>>
    where
        Self: From<Pin<S, R>>,
        R: Forwards<S>,
    {
        S::contains(self.0.id()).then(|| Read(self.0.to_read(), PhantomData))
    }

    pub fn buffer(&self) -> Result<(&[u8], Nanos), Error> {
        self.0.buffer()
    }

    pub fn seq(&self) -> u64 {
        self.0.seq()
    }

    pub fn revalidate(&self) -> Result<(), Error> {
        self.0.revalidate()
    }

    pub fn len(&self) -> Result<usize, Error> {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn is_live(&self) -> bool {
        self.0.is_live()
    }

    pub(super) fn descriptor(&self) -> TCacheRead {
        self.0.read
    }

    /// Terminal consumers such as disk I/O share storage for pins from
    /// unrelated readers. No descriptor is created and the pin stays live.
    pub fn into_inner(self) -> AcquiredRead {
        self.0
    }
}

/// A tile can own several independently drained readers on the same ring.
/// Open during tile initialization and keep the reader stationary until all
/// its pins have dropped. Only the declared operations are public.
///
/// ```compile_fail,E0603
/// use silver_common::TCacheReader;
/// ```
/// ```compile_fail,E0599
/// use silver_common::{routes::Network, typed::Reader};
/// fn bypass(reader: &mut Reader<Network>) { reader.frames(); }
/// ```
/// ```compile_fail,E0599
/// use silver_common::{routes::Cells, typed::Reader};
/// fn bypass(reader: &mut Reader<Cells>) { reader.reservations(); }
/// ```
pub struct Reader<R> {
    pub(super) inner: TCacheReader,
    role: PhantomData<R>,
}

impl<R> Reader<R> {
    pub fn new(table: TCacheTable) -> Self {
        Self { inner: TCacheReader::new(table), role: PhantomData }
    }

    #[inline]
    pub fn acquire<C, E>(&mut self, read: Read<C, E>) -> Pin<C, R>
    where
        R: Accepts<C, E>,
    {
        Pin(self.inner.acquire(read.0), PhantomData)
    }

    #[inline]
    pub fn acquire_strict<C, E>(&mut self, read: Read<C, E>) -> Option<Pin<C, R>>
    where
        R: Accepts<C, E>,
    {
        self.inner.acquire_strict(read.0).map(|pin| Pin(pin, PhantomData))
    }

    /// A cache selected by a runtime discriminator in a legacy message.
    /// Enforce membership before looking up the consumer. All members have
    /// to be open even if this particular message only uses one of them.
    #[inline]
    pub fn acquire_in<C: CacheSet>(&mut self, read: TCacheRead) -> Pin<C, R>
    where
        R: Accepts<C, Producer>,
    {
        assert!(C::contains(read.id()), "unexpected cache {:?}", read.id());
        Pin(self.inner.acquire(read), PhantomData)
    }

    #[inline]
    pub fn acquire_strict_in<C: CacheSet>(&mut self, read: TCacheRead) -> Option<Pin<C, R>>
    where
        R: Accepts<C, Producer>,
    {
        assert!(C::contains(read.id()), "unexpected cache {:?}", read.id());
        self.inner.acquire_strict(read).map(|pin| Pin(pin, PhantomData))
    }

    /// First delivery of a descriptor whose backing bytes can expire in
    /// transit. Record the emitter's floor even on a miss.
    #[inline]
    pub fn acquire_if_live_in<C: CacheSet>(&mut self, read: TCacheRead) -> Option<Pin<C, R>>
    where
        R: Accepts<C, Producer>,
    {
        assert!(C::contains(read.id()), "unexpected cache {:?}", read.id());
        self.inner.consumer(read.id()).acquire_checked(read, false).map(|pin| Pin(pin, PhantomData))
    }

    /// Best-effort retry of a producer read previously acquired by this reader.
    #[inline]
    pub fn reacquire_in<C: CacheSet>(&mut self, read: TCacheRead) -> Option<Pin<C, R>>
    where
        R: Accepts<C, Producer>,
    {
        assert!(C::contains(read.id()), "unexpected cache {:?}", read.id());
        self.inner.consumer(read.id()).reacquire(read).map(|pin| Pin(pin, PhantomData))
    }

    pub fn is_open(&self, id: TCacheId) -> bool {
        self.inner.is_open(id)
    }

    pub fn table(&self) -> &TCacheTable {
        self.inner.table()
    }

    pub fn free(&mut self) {
        self.inner.free();
    }

    pub fn free_undrained(&mut self) {
        self.inner.free_undrained();
    }

    /// Track a separate floor for each set bit (1..=63) of this source.
    /// Call once at open. None selects the producer, Some selects a declared
    /// forwarder.
    pub fn split_queues<C: Cache>(&mut self, via: Option<super::TileId>, mask: u64)
    where
        R: Accepts<C, Producer>,
    {
        let name = via.map_or("", |tile| tile.emitter(C::ID));
        self.inner.consumer(C::ID).split_queues(name, mask);
    }

    /// Account for a descriptor discarded without acquiring its bytes.
    #[inline]
    pub fn discard(&mut self, read: TCacheRead) {
        self.inner.consumer(read.id()).note(read);
    }

    /// Publish after a bounded sweep. Set the bit of each queue that did
    /// not run empty. Bit zero covers the ordinary, unlabelled inputs.
    pub fn free_except(&mut self, undrained: u64) {
        self.inner.free_except(undrained);
    }

    /// Fixtures may deliberately construct partial tables.
    #[cfg(any(test, feature = "test-util"))]
    pub fn dynamic(&mut self) -> &mut crate::test_util::TestReader {
        &mut self.inner
    }
}

macro_rules! caches {
    ($($name:ident),+ $(,)?) => {$(
        #[derive(Clone, Copy, Debug, Eq, PartialEq, flux::type_hash_derive::TypeHash)]
        pub struct $name;
        impl CacheSet for $name {
            fn contains(id: TCacheId) -> bool { id == Self::ID }
        }
        impl Cache for $name {
            const ID: TCacheId = TCacheId::$name;
        }
    )+};
}

// Widen by moving the pin, without cloning it or changing the stamp. A
// reader accepting the set must handle every member, even for nested sets.
macro_rules! cache_set {
    ($name:ident = $($member:ident)|+) => {
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        pub struct $name;
        impl CacheSet for $name {
            fn contains(id: TCacheId) -> bool { $($member::contains(id))||+ }
        }
        impl TypeHash for $name {
            const TYPE_HASH: u64 = {
                let mut hash = 0;
                $(hash = hash_u64(hash, $member::TYPE_HASH);)+
                hash
            };
        }
        $(
            impl<R> From<Pin<$member, R>> for Pin<$name, R> {
                fn from(pin: Pin<$member, R>) -> Self { pin.widen() }
            }
            impl<E> From<Read<$member, E>> for Read<$name, E> {
                fn from(read: Read<$member, E>) -> Self { read.widen() }
            }
        )+
        impl<R, E> Accepts<$name, E> for R where $(R: Accepts<$member, E>,)+ {}
        impl<R> Forwards<$name> for R where $(R: Forwards<$member>,)+ {}
    };
}
impl<C, E> Read<C, E> {
    pub(super) fn widen<S>(self) -> Read<S, E>
    where
        Read<S, E>: From<Self>,
    {
        Read(self.0, PhantomData)
    }
}
impl<C, R> Pin<C, R> {
    pub(super) fn widen<S>(self) -> Pin<S, R>
    where
        Pin<S, R>: From<Self>,
    {
        Pin(self.0, PhantomData)
    }
}

// A single list drives the actual opens, emitter bounds, and trait impls.
// The same forwarder name must be used on both sides of the connection.
macro_rules! reader {
    ($role:ident $(as $tile:ident)? {
        $( $cache:ident, $mode:ident, $kind:tt, [$($via:ident),*]; )+
    }) => {
        #[derive(Clone, Copy, Debug, Eq, PartialEq, flux::type_hash_derive::TypeHash)]
        pub struct $role;
        $(impl Emitter for $role { const TILE: TileId = TileId::$tile; })?
        $(
            impl Accepts<$cache, Producer> for $role {}
            $(impl Accepts<$cache, $via> for $role {})*
            reader!(@permission $role, $cache, $kind);
        )+
        impl Reader<$role> {
            pub fn open(&mut self) -> Result<(), Error> {
                let reader = &mut self.inner;
                $(
                    reader!(@open reader, $role, $cache, $mode, $kind);
                    reader.declare($cache::ID, &[$(emitter::<$cache, $via>()),*]);
                )+
                Ok(())
            }
        }
    };
    (@permission $role:ident, $cache:ident, forward) => {
        impl Forwards<$cache> for $role {}
    };
    (@permission $role:ident, $cache:ident, $name:literal) => {};
    (@open $reader:ident, $role:ident, $cache:ident, $mode:ident, forward) => {
        $reader.open_forwarder($role::TILE, $cache::ID, ReadMode::$mode)?;
    };
    (@open $reader:ident, $role:ident, $cache:ident, $mode:ident, $name:literal) => {
        $reader.open($cache::ID, $name, ReadMode::$mode)?;
    };
}

pub(super) use cache_set;
pub(super) use caches;
pub(super) use reader;
