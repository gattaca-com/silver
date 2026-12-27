use silver_common::SyncUpdate;

use super::{Ctx, LocalView};

impl LocalView {
    /// A head names an actual block. A checkpoint names the last block at
    /// or before its epoch boundary, which may have been skipped.
    fn reached(&self, target: SyncUpdate) -> bool {
        let (Some(slot), Some(root)) = (target.target_slot(), target.target_root()) else {
            return false;
        };
        let checkpoint = matches!(target, SyncUpdate::SyncingFinalized { .. });
        if checkpoint && self.finalized_slot() >= slot && self.finalized_root == root {
            return true;
        }
        if self.head_slot == slot {
            return self.head_root == Some(root);
        }
        self.head_slot > slot &&
            self.ancestor.is_some_and(|a| {
                a.target_slot == slot &&
                    a.block_root == root &&
                    (a.block_slot == slot || (checkpoint && a.block_slot < slot))
            })
    }
}

pub(super) fn select_target(
    ctx: &Ctx,
    block_gap: bool,
    current: Option<SyncUpdate>,
) -> Option<SyncUpdate> {
    let local = &ctx.local;
    let peers = &ctx.peers;
    if !local.have_status || (current.is_none() && !peers.received_statuses()) {
        return None;
    }
    let wall_slot = ctx.wall_slot()?;

    let unfinished = current.filter(|t| t.is_syncing() && !local.reached(*t));
    let backed = unfinished.filter(|&t| peers.backers(t) != 0);
    if let Some(target) = backed &&
        let Some(root) = target.target_root() &&
        !peers.is_excluded(&root)
    {
        return Some(target);
    }

    let cfg = &ctx.cfg;
    let max_slot = local.wall_slot.saturating_add(cfg.wall_clock_tolerance_slots);
    let epoch_lag = if block_gap { 1 } else { cfg.finalized_lag_threshold_epochs.max(1) };
    let head_lag = if block_gap || unfinished.is_some() { 0 } else { cfg.head_lag_threshold_slots };
    let local_backers = local.head_root.map_or(0, |head_root| {
        peers.backers(SyncUpdate::SyncingHead { head_slot: local.head_slot, head_root })
    });

    // Prefer a usable target, then the best-backed one, then a checkpoint. Keep
    // an unavailable candidate as evidence that we are still behind.
    let best = peers
        .candidates(cfg)
        .filter_map(|(target, backers)| {
            let slot = target.target_slot()?;
            let root = target.target_root()?;
            if slot > max_slot || slot < local.head_slot || local.reached(target) {
                return None;
            }
            let checkpoint = match target {
                SyncUpdate::SyncingFinalized { target_epoch, .. } => {
                    if target_epoch < local.finalized_epoch.saturating_add(epoch_lag) {
                        return None;
                    }
                    true
                }
                SyncUpdate::SyncingHead { .. } => {
                    // While following, gossip and fork choice handle siblings.
                    // At startup or during catch-up prefer our fork in a tie.
                    let competing = slot == local.head_slot &&
                        current != Some(SyncUpdate::Following) &&
                        backers > local_backers;
                    if slot <= local.finalized_slot() ||
                        (!competing &&
                            slot.min(wall_slot) <= local.head_slot.saturating_add(head_lag))
                    {
                        return None;
                    }
                    false
                }
                SyncUpdate::Stalled | SyncUpdate::Following => return None,
            };
            let usable = !peers.is_excluded(&root);
            Some(((usable, backers, checkpoint, slot, root), target))
        })
        .max_by_key(|(rank, _)| *rank);
    if let Some(((usable, ..), target)) = best {
        return Some(if usable { target } else { SyncUpdate::Stalled });
    }

    let peers_ahead = peers.any_peer_ahead_of(local.head_slot, wall_slot, cfg);
    let stalled = block_gap && !peers.any_peer_level_with(local.head_slot, cfg);
    if backed.is_some() || peers_ahead || stalled {
        Some(SyncUpdate::Stalled)
    } else {
        Some(SyncUpdate::Following)
    }
}
