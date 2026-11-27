# PR-0004: Explicit Inbound Datagram Port Detachment (`DatagramIngress::detach` & `detach_datagram`)

| Field | Value |
| --- | --- |
| **PR ID** | `PR-0004` |
| **Title** | Explicit Inbound Datagram Port Detachment (`DatagramIngress::detach` & `detach_datagram`) |
| **Status** | `IMPLEMENTED` |
| **Originating Gap(s)** | Seam 1 (`DatagramIngress` / `DatagramPort` inbound attachment lifecycle): inability to detach rejected or idle inbound `DatagramPort` ownership cleanly without fabricating a destructive `DatagramLink::poll_recv` error backchannel |
| **Breaking Change?** | `No (additive)` |
| **Wire Compatibility** | `Preserved (v1 byte-for-byte compatible; zero wire changes)` |

> **Self-Containment Rule:** This document will be audited by an isolated read-only reviewer who sees ONLY `DESIGN.md`, `docs/core-spec.md`, `crates/confluence-core/`, and this file—never any outer-crate code. Every claim, API signature, and proof below must stand completely on its own.

---

## 1. Exact Seam Failure

- **Affected Seam(s):** `Seam 1: Channels` (inbound Datagram link lifecycle & `DatagramPort` deduplication boundary)
- **Affected Core Surface:** `crates/confluence-core/src/seam/channel.rs` (`DatagramIngress`, `DatagramAdmission`, `DatagramLink`), `crates/confluence-core/src/engine/datagram/port.rs` (`DatagramPort`, `PortRegistry`, `PortSlot`), `crates/confluence-core/src/host/scope.rs` (`ScopeInstance::attach_datagram`, `ScopeInstance::serve_datagram_listener`), and `crates/confluence-core/src/host/node.rs` (`Node::attach_datagram`, `Node::serve_datagram_listener`)
- **Concrete Failure Mode:**
  Per `docs/core-spec.md` §6.2 ("Datagram Inbound Flow") and `seam/channel.rs:813-817`, Core intentionally enforces **no automatic action** when an attached inbound `DatagramPort` reaches `DatagramAdmission::Rejected` and enforces **no idle timeout** on `Idle` or `Rejected` ports—delegating eviction policy entirely to the embedding host. However, `DatagramIngress` (`seam/channel.rs:819-851`) exposes only read-only observation (`admission() -> DatagramAdmission` and `async fn closed() -> CoreError`), and neither `ScopeInstance` nor `Node` provides a detach operation.

  Once an inbound `DatagramLink` is attached via `ScopeInstance::attach_datagram(link)`, `Node::attach_datagram(link)`, or `serve_datagram_listener(listener)`, Core's `PortRegistry` retains:
  - One permit from `ScopeLimits::max_datagram_ports` / `NodeLimits::max_datagram_ports` (`PortPermit`),
  - A permanently running background `DatagramPort::run_pump()` task polling `self.link.recv()` (`engine/datagram/port.rs:358-377`), and
  - Strong references to `Arc<dyn DatagramLink>` and any explicitly attached `Arc<ScopeCore>`s (`PortState::scopes`).

  Because `DatagramLink` (`seam/channel.rs:596-624`) is a pure transport trait with no `close()` method, the **only** way an outer crate can cause Core to release a `Rejected` or idle `DatagramPort` today is to fabricate a terminal error inside `DatagramLink::poll_recv`—which hits four hard architectural failures:
  1. **Destroys live shared 1:N circuits and violates multi-scope isolation:** Per `docs/core-spec.md` §8.2 Rule 4, `PortRegistry` deduplicates concurrent attachments of the same `LinkId` into **one** `DatagramPort` and **one** `SlabTable` shared across outbound dials (`DatagramCarrier::open_link`), transit circuits (`DatagramTransitHandler::open`), and multiple mounted scopes. Inside `DatagramPort::run_pump()` (`port.rs:374-444`), any `Err(err)` from `self.link.recv()` **unconditionally tears down the entire `DatagramPort`**, drains `self.slab`, and aborts *every* bound `Binding` with that fabricated error—killing active outbound sessions, active transit circuits, and sibling scopes sharing the link, while polluting `PathSource::report_outcome` with bogus `PathFailure` events.
  2. **TOCTOU race against concurrent admission or outbound dials:** Even on a port that was momentarily `Idle` or `Rejected`, between inspecting `ingress.admission()` and injecting a synthetic `poll_recv` error, a concurrent outbound dial (`attach_outbound` -> `outbound_refs > 0`) or a valid arriving `SETUP_FWD` (`port.bind()`) can bind an active circuit onto that `DatagramPort`, which the fabricated `poll_recv` error then violently terminates.
  3. **Breaks Seam 1 vertical wrapper composability:** Generic listeners, demuxers, or admission watchdogs operating on `L: DatagramLink` (or wrapped links such as `EncryptedLink<UdpLink>`) do not own a private backchannel into the innermost concrete socket implementation to force `poll_recv` to fail.
  4. **Incompatible with `serve_datagram_listener` and CID quarantine continuity:** `ScopeInstance::serve_datagram_listener` (`host/scope.rs:460`) and `Node::serve_datagram_listener` (`host/node.rs:358`) discard `DatagramIngress` (`let _ = self.attach_datagram(link);`), leaving listener-based outer hosts with only `LinkId`. Meanwhile, poisoning a `DatagramLink` to force teardown forces outer demuxers to discard the link object and mint a fresh `LinkId` on reconnect, defeating `RetiredSlabCache`'s 60-second per-`LinkId` CID wrap quarantine continuity (`port.rs:944-1056`, Spec §6.5).

  Notably, `DatagramPort` **already separates inbound ownership (`node_wide` + `scopes`, mirrored in `has_inbound: AtomicBool`) from active circuit ownership (`outbound_refs: AtomicUsize`)** (`port.rs:177-225, 449-516, 1726-1784`)—so Core already possesses the exact internal retirement machinery needed to detach inbound ownership safely without harming active circuits, yet exposes none of it publicly.

---

## 2. Minimal Public API Diff

### Exact Public Rust Diff

```rust
// ===========================================================================
// 1. crates/confluence-core/src/seam/channel.rs (re-exported in confluence_core::channel)
// ===========================================================================

impl DatagramIngress {
    /// Detaches the inbound attachment associated with this [`DatagramIngress`] handle.
    ///
    /// - For a handle returned by [`crate::ScopeInstance::attach_datagram`], removes only that
    ///   scope's inbound ownership on the underlying `DatagramPort` (even if the scope was
    ///   subsequently mounted onto a [`crate::Node`]).
    /// - For a handle returned by [`crate::Node::attach_datagram`], clears node-wide inbound
    ///   ownership (`node_wide`) without disturbing explicit per-scope attachments.
    ///
    /// **Generation-scoped idempotency:** Detachment is scoped to the specific attachment
    /// generation created when this handle was returned. Calling `detach()` multiple times—or
    /// calling `detach()` on a stale handle after the same owner later detached and re-attached
    /// on a still-running shared port—is a strict no-op and never disturbs the newer attachment.
    /// (Duplicate active `attach_datagram` calls while the owner is already attached share the
    /// same attachment generation, preserving set semantics.)
    ///
    /// **Idle retirement vs. shared-port [`Self::closed`] semantics:**
    /// - If no inbound owners remain and no active circuits or cookie-retry holds exist on the
    ///   port (`outbound_refs == 0`), the `DatagramPort` retires cleanly: its `max_datagram_ports`
    ///   permit is released immediately for unrelated [`crate::LinkId`]s, its 60-second CID wrap
    ///   quarantine history is preserved under `LinkId`, its receive pump is woken to exit cleanly,
    ///   and [`Self::closed`] resolves with [`CoreError::Closed`] once the pump has exited and
    ///   dropped its `Arc<dyn DatagramLink>`.
    /// - If other inbound owners or active circuits (`outbound_refs > 0`) remain on the shared
    ///   port, inbound setups for the detached owner stop immediately while active circuits
    ///   continue uninterrupted. In this shared-port case, [`Self::closed`] does **not** resolve
    ///   until the underlying `DatagramPort` itself stops running (once all remaining inbound
    ///   owners detach and the final active circuit finishes, or the link fails with a carrier
    ///   error).
    ///
    /// **Same-tick re-attachment (`CoreError::Busy`):** When detachment initiates port retirement,
    /// attempting to re-attach the **exact same** [`crate::LinkId`]—either inbound via
    /// `attach_datagram` or outbound via `DatagramCarrier::open_link` / dialing—before the woken
    /// receive pump has finished exiting returns [`CoreError::Busy`] to uphold the single-pump
    /// invariant (never two concurrent `poll_recv` calls on one `LinkId`). Once [`Self::closed`]
    /// resolves, the pump has exited and re-attaching the same `LinkId` succeeds immediately and
    /// inherits its 60-second CID quarantine history.
    ///
    /// Non-blocking; safe to call multiple times or after port closure.
    pub fn detach(&self);
}

// ===========================================================================
// 2. crates/confluence-core/src/host/scope.rs
// ===========================================================================

impl ScopeInstance {
    /// Detaches this scope's current inbound attachment on the `DatagramPort` identified by
    /// `link_id`.
    ///
    /// Returns `true` if this scope held an active inbound attachment on a non-closing port for
    /// `link_id` that was removed, or `false` if no such attachment existed or the port was
    /// already closing (without mutating its recorded close reason).
    ///
    /// Never removes node-wide (`Node::attach_datagram`) or sibling-scope inbound ownership,
    /// and never tears down active circuits sharing `link_id`.
    ///
    /// **Shared-port [`DatagramIngress::closed`] semantics:** If other inbound owners or active
    /// circuits (`outbound_refs > 0`) remain on `link_id`, the port remains alive and any
    /// [`DatagramIngress::closed`] future for `link_id` resolves only once the underlying
    /// `DatagramPort` itself retires (with [`CoreError::Closed`]) or fails (with its terminal
    /// carrier error).
    ///
    /// **Same-tick re-attachment (`CoreError::Busy`):** If no inbound owners and no active
    /// circuits remain, the port retires cleanly with [`CoreError::Closed`]: its
    /// `max_datagram_ports` permit is freed immediately for unrelated [`LinkId`]s and its
    /// 60-second CID quarantine history is preserved, while attempting to re-attach the **exact
    /// same** `link_id`—either inbound via `attach_datagram` or outbound via
    /// `DatagramCarrier::open_link` / dialing—before the woken receive pump exits returns
    /// [`CoreError::Busy`]. Once the pump exits (guaranteed once [`DatagramIngress::closed`]
    /// resolves), re-attaching `link_id` succeeds immediately and inherits its quarantine history.
    pub fn detach_datagram(&self, link_id: LinkId) -> bool;
}

// ===========================================================================
// 3. crates/confluence-core/src/host/node.rs
// ===========================================================================

impl Node {
    /// Detaches current node-wide inbound ownership (`Node::attach_datagram`) on the
    /// `DatagramPort` identified by `link_id`.
    ///
    /// Returns `true` if `link_id` had active node-wide inbound ownership on a non-closing port
    /// that was cleared, or `false` if no node-wide attachment existed or the port was already
    /// closing (without mutating its recorded close reason).
    ///
    /// Never removes explicit per-scope attachments (`ScopeInstance::attach_datagram`) and never
    /// tears down active circuits sharing `link_id`.
    ///
    /// **Shared-port [`DatagramIngress::closed`] semantics:** If explicit per-scope inbound
    /// owners or active circuits (`outbound_refs > 0`) remain on `link_id`, the port remains
    /// alive and any [`DatagramIngress::closed`] future for `link_id` resolves only once the
    /// underlying `DatagramPort` itself retires (with [`CoreError::Closed`]) or fails (with its
    /// terminal carrier error).
    ///
    /// **Same-tick re-attachment (`CoreError::Busy`):** If no inbound owners and no active
    /// circuits remain, the port retires cleanly with [`CoreError::Closed`]: its
    /// `max_datagram_ports` permit is freed immediately for unrelated [`LinkId`]s and its
    /// 60-second CID quarantine history is preserved, while attempting to re-attach the **exact
    /// same** `link_id`—either inbound via `attach_datagram` or outbound via
    /// `DatagramCarrier::open_link` / dialing—before the woken receive pump exits returns
    /// [`CoreError::Busy`]. Once the pump exits (guaranteed once [`DatagramIngress::closed`]
    /// resolves), re-attaching `link_id` succeeds immediately and inherits its quarantine history.
    pub fn detach_datagram(&self, link_id: LinkId) -> bool;
}
```

### Behavioral, Error & Semver Contract

- **Semantics & Internal Architecture:**
  - **Strict Layer Acyclicity (`seam` Layer 1 -> `engine` Layer 4):** `DatagramIngress` lives in Layer 1 (`seam/channel.rs`) and MUST NOT import Layer 4 (`engine::datagram::port`). `seam/channel.rs` defines a crate-private `pub(crate) trait IngressDetacher: Send + Sync + 'static { fn detach(&self); }` held inside `DatagramIngress` as `Arc<dyn IngressDetacher>`. Layer 4 (`port.rs`) implements `IngressDetacher` holding only `Weak<DatagramPort>`, `DetachTarget::{NodeWide | Scope(ScopeKid)}`, and `expected_gen: u64`—guaranteeing **zero** `Arc` reference cycles (retaining `DatagramIngress` never pins `DatagramPort` or `DatagramLink` alive).

  - **Per-Attachment Generation Counter & Exact Idempotency (`PortState`):**
    - Inside `PortState` (`engine/datagram/port.rs:177-187`), replace `node_wide: bool` with `node_wide_gen: Option<u64>`, replace `scopes: HashMap<ScopeKid, Arc<ScopeCore>>` with `scopes: HashMap<ScopeKid, (Arc<ScopeCore>, u64)>`, and add `next_attach_gen: u64` (initialized to `1`, advancing monotonically via `wrapping_add(1)` skipping `0`—matching `next_watch_version` in `runtime/sync.rs:183-186`). `PortState::has_inbound_ownership()` checks `self.node_wide_gen.is_some() || !self.scopes.is_empty()`.
    - **Generation increment rule (ONLY on `absent -> present` transitions):**
      - In `attach_inbound_prepared`, if `node_wide == true`: when `st.node_wide_gen` is `None`, allocate `g = st.alloc_attach_gen()`, set `st.node_wide_gen = Some(g)`, and bind `expected_gen = g`; when `st.node_wide_gen` is already `Some(existing_gen)`, **preserve `existing_gen`** without incrementing (preserving set semantics for duplicate active `attach_datagram`).
      - Symmetrically for `scope: Some(sc)` with `kid = sc.keypair.scope_kid()`: when `kid` is absent from `st.scopes`, allocate `g = st.alloc_attach_gen()`, insert `(Arc::clone(sc), g)`, and bind `expected_gen = g`; when `kid` is already present with `(_, existing_gen)`, **preserve `existing_gen`**.
      - In `adopt_from` Step 3 (`port.rs:1678`), adopted standalone ports set `st.node_wide_gen = None` while preserving `st.scopes` entries and their exact `(Arc<ScopeCore>, u64)` generations intact—so `DatagramIngress` handles created on a standalone `ScopeInstance` continue matching `expected_gen` seamlessly after `Node::add_scope`.
    - **Generation-checked vs. unconditional detachment:**
      - `DatagramIngress::detach(&self)` invokes internal `DatagramPort::detach_inbound(target, Some(expected_gen))` (using the exact owner-upgrade retry loop of `try_retire_if_idle()` at `port.rs:451-513`, so standalone handles remain valid after `Node` adoption). Detachment removes `node_wide_gen` **only if** `st.node_wide_gen == Some(expected_gen)`, or removes `kid` from `st.scopes` **only if** `st.scopes.get(&kid).is_some_and(|(_, g)| *g == expected_gen)`. Therefore, in a shared-port sequence `attach (ing1, gen=1) -> ing1.detach() -> re-attach (ing2, gen=2) -> stale ing1.detach()`, the stale call sees `gen=2 != 1` and is a strict no-op, leaving `ing2` attached!
      - `ScopeInstance::detach_datagram(&self, link_id)` and `Node::detach_datagram(&self, link_id)` invoke `PortRegistry::detach_inbound(link_id, target, None)` (unconditional removal of whatever current active generation belongs to that owner).
    - **`st.closing == true` guard (exact return & close-reason preservation):** Under `Level 2 (PortRegistry::inner) -> Level 3 (DatagramPort::state)`, if `st.closing` is already `true`, **both** `ScopeInstance::detach_datagram` and `Node::detach_datagram` immediately return **`false`** without mutating `st.close_reason` (and `DatagramIngress::detach` is a no-op without mutating `st.close_reason`). Thus an earlier terminal carrier error recorded by `run_pump()` is never overwritten by `CoreError::Closed`, and callers never receive a misleading `true` for an already-closing port.

  - **Idle Retirement (Case A) vs. Shared-Circuit Preservation (Case B):**
    - After removing the matching owner entry (only when `!st.closing`), update `port.has_inbound.store(st.has_inbound_ownership(), Ordering::SeqCst)` atomically under `PortState`.
    - **Case A (`!st.has_inbound_ownership() && port.outbound_refs.load(SeqCst) == 0`):** Atomically under `Level 2 (PortRegistry::inner) -> Level 3 (DatagramPort::state) -> Level 4 (DatagramPort::slab)`:
      1. Drains `port.slab` into `SlabHistory` and inserts it into `reg.retired_slabs` under `link_id` (preserving the 60-second CID wrap quarantine history, Spec §6.5).
      2. Marks `st.closing = true`, records `st.close_reason.get_or_insert(CoreError::Closed)`, clears `st.owner = Weak::new()`, removes `link_id` from `reg.ports`, and takes `st.port_permit`.
      3. Calls `reg.record_draining_pump(link_id, Arc::clone(&port.pump_alive))` (see single-pump coverage below).
      4. **Strictly after releasing all locks:** drops `PortPermit` (immediately freeing the `max_datagram_ports` slot and decrementing `active_datagram_ports` so unrelated `LinkId`s can attach without yielding!) and any removed `Arc<ScopeCore>`, then calls `port.wake_pump()`.
    - **Case B (`st.has_inbound_ownership() || port.outbound_refs.load(SeqCst) > 0`):**
      - The port remains registered and running in `reg.ports` (`st.closing` stays `false`, `st.close_reason` stays `None`).
      - If `!has_inbound_ownership()`, `dispatch_inbound_packet` immediately ignores all subsequent `Cid::UNBOUND` (`SETUP_FWD` / `SETUP_FRAG`) packets (`port.rs:544-546`).
      - Active sessions, transit circuits, and 3-second cookie-retry holds continue with zero interruption.
      - The instant the final `OutboundPortHold` drops (`outbound_refs` transitions `1 -> 0` while `!has_inbound`), `OutboundPortHold::drop` (`port.rs:218-224`) wakes `run_pump()`, which automatically retires the port via `try_retire_if_idle()` with `CoreError::Closed`.
      - If the host later re-attaches the same `LinkId` while the port is still running for outbound circuits (or another inbound owner), `attach_inbound_prepared` (`port.rs:1364-1388`) seamlessly re-enables inbound ownership on the existing `DatagramPort` with a fresh attachment generation (`absent -> present`) without spawning a second pump.

  - **Exact `run_pump()` Teardown, Drop, `pump_alive`, and `closed_tx` Ordering:**
    - At `DatagramPort` creation (both `attach_inbound_prepared` and `attach_outbound_prepared`), initialize `pump_alive: Arc<AtomicBool> = Arc::new(AtomicBool::new(true))` stored as a field on `DatagramPort`, and construct an RAII `PumpAliveGuard(Arc<AtomicBool>)` (whose `Drop` executes `self.0.store(false, Ordering::Release)`) moved into `SpawnPump = (Arc<dyn TaskSpawner>, Arc<DatagramPort>, PumpAliveGuard)` and passed as an argument into `async fn run_pump(self: Arc<Self>, pump_guard: PumpAliveGuard)`. Passing `pump_guard` at spawn time guarantees `pump_alive` becomes `false` even if an executor drops/cancels the unpolled task before its first poll.
    - Exact normal exit order in `run_pump(self, pump_guard)`:
      1. **Exit `recv()` loop:** `race2(stop_rx.changed(), self.link.recv())` finishes or `is_closing()` / `try_retire_if_idle()` breaks out, dropping the `self.link.recv()` future.
      2. **Complete synchronized teardown loop** (`port.rs:387-439`): mark `st.closing = true`, set `st.close_reason` if `None`, drain `self.slab` into `reg_inner.retired_slabs`, remove `self.link_id` from `reg_inner.ports` and call `reg_inner.record_draining_pump(self.link_id, Arc::clone(&self.pump_alive))`, clear `st.owner`/`st.node_wide_gen`/`st.scopes`, take `st.port_permit`, then drop `dropped_permit` and `dropped_scopes` strictly outside all locks (`port.rs:441-442`).
      3. **Capture terminal state & watch handle:** `let final_reason = self.terminal_err();` and `let closed_tx = self.closed_tx.clone();` (keeping `WatchState::senders >= 1` across step 4 so waiters do not wake prematurely with `senders == 0`).
      4. **Drop pump's port & link references:** `drop(stop_rx); drop(self);` — releasing the pump's `Arc<DatagramPort>` (and therefore releasing `Arc<dyn DatagramLink>`) strictly *before* clearing `pump_alive` or waking `closed()`.
      5. **Release single-pump guard:** `drop(pump_guard);` — stores `pump_alive.store(false, Ordering::Release)`, establishing a happens-before edge to every `pump_alive.load(Ordering::Acquire)` in `draining_pumps` so any subsequent re-attach sees finalized `retired_slabs`, freed `PortPermit`, and dropped pump `Arc<dyn DatagramLink>`.
      6. **Notify closed waiters last:** `closed_tx.send(Some(final_reason));` — guarantees that the instant `DatagramIngress::closed().await` resolves, `pump_alive` is `false`, `retired_slabs` is populated, `Arc<dyn DatagramLink>` has been dropped by the pump, and re-attaching the exact same `LinkId` succeeds immediately!

  - **Complete `draining_pumps` Single-Pump Coverage & Bounded $O(1)$ Memory:**
    - `RegistryInner` (`port.rs:1076-1084`) stores `draining_pumps: HashMap<LinkId, Arc<AtomicBool>>` and `draining_prune_at: usize` (initialized to `64`) under the existing Level 2 `PortRegistry::inner` mutex (zero new locks).
    - **Lazy & bounded pruning ($O(1)$ steady-state memory, $O(1)$ amortized time):**
      - `RegistryInner::is_pump_draining(&mut self, link_id: LinkId) -> bool`: looks up `link_id`; if `Some(alive)` and `alive.load(Ordering::Acquire)` is `true`, returns `true`; if `false`, lazily removes `link_id` and returns `false`.
      - `RegistryInner::record_draining_pump(&mut self, link_id: LinkId, pump_alive: Arc<AtomicBool>)`: if `!pump_alive.load(Ordering::Acquire)`, removes any dead entry for `link_id` and returns immediately without inserting. Otherwise, if `self.draining_pumps.len() >= self.draining_prune_at`, runs `self.draining_pumps.retain(|_, alive| alive.load(Ordering::Acquire))` and resets `self.draining_prune_at = self.draining_pumps.len().saturating_mul(2).max(64)` before inserting `(link_id, pump_alive)`. Live-preserving: never overwrites an existing live (`true`) entry with a dead (`false`) entry. Cycling an unbounded stream of distinct ephemeral peer `LinkId`s therefore retains at most `64` dead entries ($O(1)$ steady-state memory) while avoiding $O(N^2)$ scans during bulk shutdown of thousands of ports.
    - **Complete lifecycle coverage across every attach / prune / handoff path:**
      1. **`attach_inbound_prepared` (`port.rs:1322-1462`):** When an existing entry in `reg.ports` has `st.closing == true`, prunes it (draining `slab` -> `retired_slabs`, deferring `PortPermit` and `Arc<ScopeCore>` drops outside locks), calls `reg.record_draining_pump(link_id, Arc::clone(&existing.pump_alive))`, and falls through to `if reg.is_pump_draining(link_id) { return Err(CoreError::Busy); }`. Also checks `reg.is_pump_draining(link_id)` when `link_id` is absent from `reg.ports` (e.g., already removed by `detach_inbound`, `try_retire_if_idle`, `detach_scope_and_snapshot`, or `shutdown_ingress`).
      2. **`attach_outbound_prepared` (`port.rs:1477-1614`):** Applies the **identical** `st.closing == true` prune -> `record_draining_pump` + `reg.is_pump_draining(link_id)` -> `Err(CoreError::Busy)` check (preventing a same-tick outbound dial on the same `LinkId` from spawning a second `poll_recv` pump while a detached inbound pump is still draining!). Also records `observed.pump_alive` if `find_observed_live_port` races with `closing`.
      3. **`RegistryInner::prune_closing_ports` (`port.rs:1089-1114`), `find_observed_live_port` (`port.rs:1118-1129`), and `try_retire_if_idle` (`port.rs:498-512`):** Every closing/retired port removed from `ports` or `observed_live_ports` records `port.pump_alive` into `draining_pumps`.
      4. **`check_prior_registries` (`port.rs:1247-1293`):** Extends `PriorLookup` with `PriorLookup::DrainingPump(Option<(Arc<PortRegistry>, SlabHistory)>)`. While inspecting each `prior.inner` one at a time (never nesting Level 2 locks), if a `st.closing == true` port is pruned from `prior.ports`, records `existing.pump_alive` in `prior.draining_pumps`, and checks `preg.is_pump_draining(link_id)` returning `PriorLookup::DrainingPump(inherited)`. Both `attach_inbound_prepared` and `attach_outbound_prepared` restore `inherited` history and return `Err(CoreError::Busy)`.
      5. **`detach_scope_and_snapshot` (`port.rs:1726-1784`) & `PortSlot::unmount_from` (`port.rs:1947-1958`):** Records `port.pump_alive` into `node_ports`'s `draining_pumps` for every retired/pruned port AND returns live draining `(LinkId, Arc<AtomicBool>)` entries alongside `remaining_live` so `unmount_from` merges them into `self.standalone` (protecting against same-tick re-attach even if the `Node` drops immediately after `remove_scope`!).
      6. **`shutdown_ingress` (`port.rs:1809-1854`), `snapshot_live_and_retired` (`port.rs:1789-1803`), & `PortSlot::unmount_from_dropped_node` (`port.rs:1962-1974`):** `shutdown_ingress` records `port.pump_alive` for every retired port; `snapshot_live_and_retired` prunes dead entries and includes live `draining_pumps: Vec<(LinkId, Arc<AtomicBool>)>` inside `DropHandoffSnapshot`; `unmount_from_dropped_node` merges them into `self.standalone` via `merge_draining_pumps`.
      7. **`adopt_from` (`port.rs:1622-1715`):** After `prune_closing_ports` on `dst` and `src`:
         - **Step 1 validation (before acquiring permits or mutating either registry):** For every `link_id` in `src.ports.keys()`, returns `Err(CoreError::AlreadyPublished)` if `dst.ports.contains_key(link_id)` and `Err(CoreError::Busy)` if `dst.is_pump_draining(*link_id)` (and symmetrically returns `Err(CoreError::Busy)` if any live `dst.ports` key has a still-draining pump in `src`).
         - **Step 3:** Any `src` port discovered `st.closing == true` concurrently records `port.pump_alive` into `dst.draining_pumps`.
         - **Live-preserving merge:** Drains `src.draining_pumps` into `dst.draining_pumps`, inserting only entries with `alive.load(Ordering::Acquire) == true` (via `dst.record_draining_pump`), never overwriting a live `true` entry in `dst` with a dead `false` entry.

  - **In-Flight Setup Interaction:** If a `handle_datagram_setup` task was spawned right before Case A retirement, `port.bind()` checks `st.closing` (`port.rs:301`) and fails cleanly with `CoreError::Closed` (releasing all pending/session permits without leaking a circuit).
  - **`DatagramIngress::closed()` Semantics on Shared Ports:** As documented directly in Section 2 rustdoc, `DatagramIngress::closed()` resolves when the underlying `DatagramPort` stops running: promptly with `CoreError::Closed` in Case A (after teardown, `Arc<dyn DatagramLink>` drop, and `pump_alive = false`), or once remaining inbound owners detach and active circuits finish (or the link fails) in Case B.

- **Error Taxonomy (`CoreErr` / `FailureClass` / `is_retryable()`):** Unchanged. No new `CoreError` variants or wire error codes. Clean retirement reports `CoreError::Closed` (`FailureClass::LocalInvalid`, `is_retryable() == false`). Same-tick re-attach (inbound or outbound) or `adopt_from` against a `LinkId` whose woken pump has not yet exited returns existing `CoreError::Busy` (`is_retryable() == true`).
- **Object Safety / Zero-Cost Composition / Feature Gating:** Zero changes to any Seam 1 trait (`DatagramLink`, `DatagramCarrier`, `DatagramListener`), preserving full dyn-safety of `DatagramLink` and static zero-cost decorator composition. Zero `serde` impact.
- **Semver & Breaking-Change Discipline:** 100% additive (minor semver). Zero breaking changes.

---

## 3. Generality Test

1. **Archetype 1 — Shared-Socket Multi-Peer UDP Demuxer (`DatagramListener` / `attach_datagram`):**
   - *Use case:* A UDP transport crate binds a single OS UDP socket shared across thousands of remote `SocketAddr` peers (and potentially carrying non-Core STUN/ICE probes on byte-0 opcodes outside `0x10..=0x3F`). When a peer passes `precheck_datagram_setup`, the demuxer creates a per-peer `DatagramLink` with a stable `LinkId::allocate()`, attaches it via `node.attach_datagram(link)`, and runs an idle/rejected-admission sweeper using the injected `Clock`.
   - *How it uses the exact proposed API:* When a peer's `ingress.admission()` transitions to `DatagramAdmission::Rejected` (e.g., failed authorization or wrong plane) or stays `Idle` past the demuxer's grace window, the sweeper calls `ingress.detach()` (and optionally awaits `ingress.closed().await` before recycling the peer table entry). If that same remote peer simultaneously has an active outbound dial over the shared `UdpPeerLink`, Core preserves the outbound session cleanly while disabling inbound admission; if idle, Core frees the `PortPermit` immediately and preserves the 60-second `SlabHistory` if the peer reconnects.

2. **Archetype 2 — Composable Link-Encrypted / Cross-Plane Transport Wrapper + `serve_datagram_listener`:**
   - *Use case:* A generic transport adapter (e.g., a Datagram-over-Stream framer or link-layer AEAD wrapper implementing `DatagramListener<Link = WrappedLink<L>>`) runs behind `node.serve_datagram_listener(listener)` (which does not return `DatagramIngress` handles to the listener). Its outer link supervisor tracks link idle timers and link-level rekeying/teardown policies per `LinkId`, holding only `WeakNode` (or `WeakScope`).
   - *How it uses the exact proposed API:* When an idle inbound `WrappedLink` expires without ever establishing a circuit, the supervisor calls `node.detach_datagram(link_id)` (or `scope.detach_datagram(link_id)` for single-scope hosts) to release Core's `DatagramPort` cleanly without needing to mutate inner wrapped link state or synthesize a fake transport error.

3. **Archetype 3 — Multi-Scope Per-Tenant Inbound Policy Controller:**
   - *Use case:* A multi-scope `Node` hosts two isolated scopes (`scope_a`, `scope_b`) that both attach the same underlying neighbor `DatagramLink` (same `LinkId`) via `scope_a.attach_datagram(link.clone())` and `scope_b.attach_datagram(link.clone())`. Tenant A disables inbound acceptance on that neighbor link while Tenant B continues operating over it.
   - *How it uses the exact proposed API:* Tenant A calls `ingress_a.detach()` or `scope_a.detach_datagram(link_id)`. Core removes *only* `scope_a` from `PortState::scopes`, leaving `scope_b`'s inbound admission and active circuits completely undisturbed on the shared `DatagramPort`.

---

## 4. Core Invariant & Spec Audit

- **10 Core Invariants ([DESIGN.md §5](../../DESIGN.md#5-core-invariants-checklist), [docs/core-spec.md §2.4](../core-spec.md#24-the-10-core-invariants)):**
  - *Invariant 2 (Strict Plane Separation):* Scoped strictly to Datagram `DatagramPort` ingress management; Stream plane is untouched.
  - *Invariant 3 (Pure, Composable, Locally Private Channels):* Keeps `DatagramLink` 100% pure (zero close backchannels or Core lifecycle hooks added to Seam 1 transport traits) and allows arbitrary vertical wrappers (`EncryptedLink<L>`, cross-plane adapters) to compose cleanly.
  - *Invariant 8 & 10 (Host Sovereignty & Unlinkable Rootless Scopes):* Strictly enforces per-owner isolation (`ScopeInstance::detach_datagram` cannot detach `node_wide` or another scope; `Node::detach_datagram` cannot strip an explicit per-scope attachment; stale `DatagramIngress::detach` handles cannot detach a newer attachment generation).
  - *Invariant 9 (Honest Path & MTU Failure Surfacing):* Eliminates fabricated `CoreError::Carrier` errors on `poll_recv` that previously corrupted `PathSource::report_outcome` with fake `PathFailure`s and killed active circuits on shared links, and ensures `st.closing == true` never overwrites a real recorded carrier failure with `CoreError::Closed`.
  - *Spec §6.2 (`DatagramAdmission::Rejected` non-auto-close rule):* Preserved 100%—Core still takes zero automatic action on `Rejected` or `Idle`; detachment occurs **only** when explicitly invoked by the host.
  - *Spec §6.5 (`SlabTable` 60 s CID wrap quarantine):* Preserved 100%—retirement via `detach` drains `SlabTable` into `RetiredSlabCache` under `link_id` strictly before `pump_alive` is cleared (`Ordering::Release`), never evicting unexpired quarantine histories.

- **Core Non-Goals ([DESIGN.md §1](../../DESIGN.md#non-goals-for-the-core), [docs/core-spec.md §2.3](../core-spec.md#23-non-goals-for-core)):**
  - Core still imposes **zero** idle timeout policies, zero socket/peer eviction heuristics, and zero transport-layer signaling—all timeout/eviction decisions remain strictly in outer crates.

- **Memory Safety (`#![forbid(unsafe_code)]`) & Secret Zeroization ([docs/core-spec.md §1.4](../core-spec.md#14-safety-portability--dependency-constraints)):**
  - 100% safe Rust (`#![forbid(unsafe_code)]`). Touches no cryptographic keys or credentials.

- **Runtime Independence ([docs/core-spec.md §1.4, §8.1](../core-spec.md#14-safety-portability--dependency-constraints)):**
  - Uses only Core's existing runtime-independent `Watch<u64>` (`stop_tx`), `Watch<Option<CoreError>>` (`closed_tx`), `AtomicBool`, `Clock::now()`, and standard mutex/arc primitives. Adds zero async runtime dependencies, zero OS timers, and zero background tasks.

- **Hot-Path Allocation, Lock Hierarchy, Memory Bounds & Safe Logging ([docs/core-spec.md §4.8, §8.3, §9.3, §9.4](../core-spec.md#83-zero-copy-packet-buffer-packetbuf-contract)):**
  - **Zero hot-path overhead:** Steady-state `DG_DATA` packet dispatch (`dispatch_inbound_packet`, `port.rs:524-541`) is completely untouched (zero added branches, locks, or allocations). Pre-DH `ScopeKid`/`mac1` rejection remains strictly zero-allocation.
  - **Lock hierarchy audit (`engine/datagram/port.rs:7-16`):**
    - `ScopeInstance::detach_datagram`: `Level 1.5 (PortSlot::state read) -> Level 2 (PortRegistry::inner) -> Level 3 (DatagramPort::state) -> Level 4 (DatagramPort::slab)`.
    - `Node::detach_datagram` & `DatagramIngress::detach`: `Level 2 (PortRegistry::inner) -> Level 3 (DatagramPort::state) -> Level 4 (DatagramPort::slab)`.
    - `check_prior_registries`: locks `prior_registries` (Level 2.5 leaf) alone, releases it, then locks each `prior.inner` one at a time (never nested with `self.inner`).
    - `draining_pumps` and `draining_prune_at` live inside `RegistryInner` (existing Level 2 lock—zero new mutexes); `node_wide_gen`, `scopes` generation tuple, and `next_attach_gen` live inside `PortState` (existing Level 3 lock—zero new mutexes).
    - `PortPermit` and removed `Arc<ScopeCore>` are always dropped strictly **after** releasing all locks, and `port.wake_pump()` is called outside locks—preventing lock inversions and reentrant `Drop` deadlocks.
  - **Bounded memory & single-pump soundness:** Lazy/amortized pruning in `RegistryInner::draining_pumps` keeps steady-state dead-entry overhead at $O(1)$ (`<= 64` entries) across unlimited ephemeral peer churn; `PumpAliveGuard` (`Ordering::Release` after `drop(self)` and before `closed_tx.send`) plus `Acquire` loads across all attach, prune, unmount, drop, and adopt paths strictly guarantees at most one active `poll_recv` pump per `LinkId` at all times.
  - **Graceful shutdown & draining:** Fully compatible with `ScopeInstance::begin_shutdown()`, `Node::close_admission()`, `Node::remove_scope()`, and `Node::drop()`.
  - **Safe logging:** Logs no secrets, credentials, or untrusted strings.

- **v1 Wire Compatibility ([docs/core-spec.md §1.2, §4, §5](../core-spec.md#12-normative-vs-redesignable-boundary)):**
  - 100% byte-for-byte v1 wire compatible; zero wire changes.

---

## 5. Zero-Privilege Check

- **Public Surface Only:** `DatagramIngress::detach(&self)` (`confluence_core::channel::DatagramIngress`), `ScopeInstance::detach_datagram(&self, LinkId) -> bool`, and `Node::detach_datagram(&self, LinkId) -> bool` are standard `pub` methods accessible identically to every third-party crate depending on `confluence-core`.
- **Zero Hidden Hooks:** Requires zero `#[doc(hidden)]` APIs, zero private trait methods, zero consumer-specific special casing, and zero reliance on `test-support` or `__conformance`.
- **Self-Sufficient Documentation:** All three methods' Section 2 rustdoc (and `docs/outer-crate-dev-guide.md`) explicitly document per-owner scoping, generation-scoped idempotency on `DatagramIngress::detach`, `false` return without mutating `close_reason` on already-closing ports, shared-port circuit preservation and `closed().await` behavior, and the same-tick `CoreError::Busy` re-attachment rule for both inbound and outbound attaches—leaving zero undocumented conventions.

---

## 6. Why Not an Outer Crate

1. **Workaround A — Fabricate a Terminal `poll_recv` Error Backchannel on the Concrete `DatagramLink`:**
   - *Attempted design:* Add an internal `AtomicBool` + `Waker` close switch to a custom `UdpPeerLink` so the outer demuxer forces `poll_recv` to return `Err(CoreError::Closed)` when evicting an idle or `Rejected` peer.
   - *Concrete failure (composability / correctness / protocol safety):*
     1. **Violently aborts unrelated active sessions on shared links:** Because `PortRegistry` deduplicates by `LinkId`, forcing `poll_recv` to error tears down the entire `DatagramPort` (`port.rs:374-444`), killing every active outbound dial, transit circuit, and sibling-scope session sharing that `LinkId`—and races catastrophically with a concurrent outbound dial or newly admitted inbound setup arriving between the `admission()` check and the injected error.
     2. **Breaks Seam 1 composability:** Any outer wrapper (`EncryptedLink<L>`, `DatagramOverStream<S>`) or generic listener consumer holding `L: DatagramLink` cannot reach through opaque decorator layers to trigger a concrete type's private error switch.
     3. **Poisons the link & breaks 60 s CID quarantine continuity:** Once `poll_recv` is poisoned, re-establishing communication with the same peer requires allocating a new link with a different `LinkId`, disconnecting it from `RetiredSlabCache`'s 60-second CID wrap quarantine history (`SlabHistory`) for the old `LinkId`.

2. **Workaround B — Leave `Idle` / `Rejected` Ports Permanently Attached Until `Node` / `ScopeInstance` Drops:**
   - *Attempted design:* Drop the `DatagramIngress` handle and ignore `Rejected` / idle ports in Core while evicting only the outer crate's own peer-table entry.
   - *Concrete failure (liveness / DoS / resource leak):* Dropping `DatagramIngress` does NOT detach `DatagramPort`. Every rejected or idle peer permanently consumes one `PortPermit` from `max_datagram_ports` (`4096` default), leaks one background `run_pump()` task blocked in `poll_recv`, and pins `Arc<dyn DatagramLink>` + `Arc<ScopeCore>` in `PortRegistry::inner.ports`—enabling trivial port-table exhaustion (`CoreError::Busy`) against legitimate peers.

3. **Workaround C — Maintain Separate `LinkId`s for Inbound vs. Outbound Traffic to Avoid Killing Outbound Sessions:**
   - *Attempted design:* Mint one `LinkId` for `attach_datagram` and a second `LinkId` for `DatagramCarrier::open_link` to the same neighbor, so poisoning the inbound link's `poll_recv` doesn't kill outbound sessions.
   - *Concrete failure (protocol correctness & Spec §8.2 violation):* Splitting one physical peer link into two `DatagramPort`s creates two independent `SlabTable`s allocating overlapping `Cid`s over the same underlying socket/peer tuple, causing inbound `DG_DATA`/`SETUP_OK` packets to be misrouted or dropped unless the outer demuxer inspects Core's wire opcodes and CIDs—violating Core Invariant #3 ("Channels are pure, composable, and locally private"; zero Core framing/CID inspection inside Seam 1).

---

## Verification & Test Plan

- **Unit & Protocol-State Tests (in `crates/confluence-core/`):**
  - *Idle & Rejected detachment (`DatagramIngress::detach`, `ScopeInstance::detach_datagram`, `Node::detach_datagram`):*
    - Attach an inbound `DatagramLink`, observe `Idle` and `Rejected` (after denied/wrong-plane setup), call `ingress.detach()`, verify `active_datagram_ports` drops to `0` synchronously before yielding, `max_datagram_ports` permit is immediately reusable by a new unrelated `LinkId`, `ingress.closed().await` resolves with `CoreError::Closed`, and immediately upon `ingress.closed().await` resolving, `Arc::strong_count(&link) == 1` (confirming `drop(self)` strictly precedes `drop(pump_guard)` and `closed_tx.send`).
    - Verify `scope.detach_datagram(link_id)` and `node.detach_datagram(link_id)` return `true` when present on a non-closing port, `false` when absent, `false` without mutating `st.close_reason` when `st.closing == true`, and are idempotent on repeat calls.
  - *Generation-scoped idempotency on shared-port re-attachments:*
    - On a shared port (tested both with `outbound_refs > 0` and with a sibling inbound owner): execute `ing1 = attach -> ing1.detach() -> ing2 = re-attach same owner on shared port -> stale ing1.detach()`. Verify `ing1`'s second `detach()` is a strict no-op and `ing2` remains attached and continues accepting inbound setups, while `ing2.detach()` cleanly detaches the owner.
    - Also verify duplicate active `attach_datagram` for the same owner preserves set semantics (both handles share one generation; detaching either clears ownership once; subsequent detach on the other is a no-op even after a later re-attachment).
  - *Shared-port active-circuit preservation (`outbound_refs > 0`):*
    - Share one `LinkId` between inbound `attach_datagram` AND an active outbound `E2eDatagram` session (or active transit circuit). Call `ingress.detach()` / `detach_datagram(link_id)`.
    - Verify: (a) the active `E2eDatagram` session continues sending/receiving uninterrupted with zero errors, (b) new inbound `SETUP_FWD` packets on that link are immediately ignored (`!has_inbound`), (c) `ingress.closed()` stays pending while the active circuit is alive, (d) re-attaching `attach_datagram(same_link)` re-enables inbound admission on the same port cleanly, and (e) once the active session closes while detached, the port auto-retires with `CoreError::Closed` and `active_datagram_ports == 0`.
  - *Multi-scope & node-wide ownership isolation:*
    - Mount `scope_a` and `scope_b` on `Node`; attach the same `LinkId` via `scope_a.attach_datagram`, `scope_b.attach_datagram`, and `node.attach_datagram`.
    - Verify `scope_a.detach_datagram(id)` (or `ingress_a.detach()`) removes only `scope_a`, `node.detach_datagram(id)` (or `ingress_node.detach()`) clears only `node_wide` while `scope_b` keeps accepting setups, and detaching `scope_b` finally retires the idle port.
  - *Standalone-to-Node adoption continuity:*
    - Attach `link` on a standalone `ScopeInstance`, retain `ingress`, mount scope via `node.add_scope(scope)`, then call `ingress.detach()` (and separately test `scope.detach_datagram(id)`): confirm the adopted port preserves its scope attachment generation in `Node`'s registry and detaches/retires cleanly.
  - *Complete single-pump `draining_pumps` coverage & CID quarantine continuity (`R2-DG-02` / `R2-DG-03`):*
    - **Same-tick inbound & outbound re-attach:** Wrap slot 0 across all 255 generations on `link_0`, detach `link_0`, verify that before the woken pump exits BOTH a same-tick inbound `attach_datagram(link_0)` AND a same-tick outbound `attach_outbound(link_0)` (outbound dial) fail with `CoreError::Busy` (never spawning a duplicate `poll_recv` task); then drive pump exit (`ingress.closed().await`), re-attach `link_0` within 60 s (both inbound and outbound tested), and verify it succeeds immediately and slot 0 remains quarantined (allocates slot 1, gen 1).
    - **Same-tick unmount / `Node::drop` + re-attach & `adopt_from`:** Mount a scope on `Node`, attach `link_0` to that scope, trigger retirement via `Node::remove_scope` (and separately via `Node::drop`), and on the same tick before the woken pump exits assert that both `scope.attach_datagram(link_0)` and outbound `attach_outbound(link_0)` on the restored standalone scope fail with `CoreError::Busy`, then succeed once the pump exits. Separately verify `Node::add_scope` (`adopt_from` Step 1) fails with `CoreError::Busy` if `Node` has a live draining pump for a `LinkId` currently active on the standalone scope.
    - **Bounded `draining_pumps` memory ($O(1)$ steady state):** Cycle `1,000+` distinct ephemeral `LinkId`s through `attach -> detach -> drive pump exit` and assert `reg.inner.draining_pumps.len()` stays strictly bounded (`<= 64`, never growing linearly with historical peer count).
- **Invariant / Zero-Alloc / Concurrency Tests:**
  - *Multi-threaded race stress test & exact linearization:* Race `DatagramIngress::detach()` / `detach_datagram()` against concurrent `DatagramPort::bind()`, fatal `poll_recv` link errors (`CoreError::Carrier`), `Node::add_scope()`, and `Node::remove_scope()` across real OS threads to prove zero deadlocks and zero panics:
    - **Deterministic `Carrier` preservation:** When `outbound_refs > 0` (active circuit / `OutboundPortHold` held) OR once `st.close_reason` is already set (`st.closing == true`), a concurrent/subsequent `detach` **deterministically** preserves `CoreError::Carrier` (and `detach_datagram` returns `false` once `st.closing == true`), never overwriting it with `CoreError::Closed`.
    - **Idle-port race linearization:** On an idle port (`outbound_refs == 0`), a concurrent `detach()` racing a fatal `poll_recv` error legitimately linearizes to **either** `CoreError::Closed` (if `detach()` committed Case A before `run_pump` observed the error) **or** `CoreError::Carrier` (if `run_pump` observed the error and set `st.closing = true` first), with zero panics, zero leaked permits, and consistent `terminal_err()` / `closed().await`.
  - *Zero-allocation hot-path verification:* Confirm existing `tests/primitives.rs` counting-allocator suites pass with strictly 0 allocations.
- **v1 Wire-Compatibility Verification:**
  - Confirm all existing Datagram, Stream, multi-scope `Node`, and v1 wire conformance tests pass without modification.
- **Documentation Updates:**
  - [x] Update `docs/outer-crate-dev-guide.md` (§6.1 Datagram Admission Lifecycle, §7.4 Shutdown, and remove item 10 from §8).
  - [x] Update `docs/core-spec.md` §6.2 / §8.2 notes to document explicit inbound detachment alongside `DatagramIngress` (zero wire changes).
- **Workspace Gate:**
  - [x] `cargo test --workspace` passes with zero regressions.

---

## Review Record

> *Filled in exclusively after isolated read-only review (see [README.md](README.md#stage-2--in-review-isolated-reviewer-protocol)).*

### Round 1 (Historical)

- **Review Round:** `Round 1`
- **Reviewer Verdict:** `REVISE`
- **Context Isolation Attestation:** `Verified — isolated read-only reviewer inspected ONLY DESIGN.md, docs/core-spec.md, crates/confluence-core/, and this PR document.`

#### Round 1 Per-Rubric Scores

| # | Rubric Item | Score (`PASS` / `CONCERN` / `FAIL`) | Notes |
| --- | --- | --- | --- |
| 1 | Exact Seam Failure | `PASS` | Concrete Seam 1 inbound `DatagramPort` lifecycle wall verified in `seam/channel.rs` and `engine/datagram/port.rs`. |
| 2 | Minimal Public API Diff | `CONCERN` | Section 2 rustdoc omitted same-tick `CoreError::Busy` re-attachment rule (inbound + outbound) and shared-port `closed().await` semantics across all 3 methods; `st.closing == true` return behavior was underspecified. |
| 3 | Generality Test | `PASS` | Three distinct third-party outer-crate archetypes solidly substantiated. |
| 4 | Core Invariant & Spec Audit | `CONCERN` | Identified three concurrency/memory bugs in internal design: (a) `DatagramIngress::detach()` non-idempotent across shared-port `attach -> detach -> re-attach -> stale detach`; (b) incomplete `draining_pumps` coverage (`attach_outbound_prepared`, `check_prior_registries`, `snapshot_live_and_retired`/`unmount_from_dropped_node`, `adopt_from`, `detach_scope_and_snapshot`, `shutdown_ingress`) and unbounded map growth; (c) `run_pump()` cleared `pump_alive` before teardown completion and before `drop(self)`. |
| 5 | Zero-Privilege Check | `CONCERN` | Same-tick `CoreError::Busy` and shared-port `closed().await` rules were in prose rather than all 3 methods' public rustdoc. |
| 6 | Why Not an Outer Crate | `PASS` | Outer-crate workarounds soundly refuted. |

#### Round 1 Required Revisions (All 5 Resolved in Round 2)

1. **[Resolved in Round 2 — Generation-scoped `DatagramIngress::detach()` idempotency]:** Added monotonic per-attachment generation counter (`u64`) inside `PortState` (`node_wide_gen: Option<u64>`, `scopes: HashMap<ScopeKid, (Arc<ScopeCore>, u64)>`, `next_attach_gen: u64`), incremented only on `absent -> present` transitions (preserving set semantics for duplicate active attaches), with `expected_gen: u64` stored in `IngressDetacher` and dedicated shared-port stale-detach test in `## Verification & Test Plan`.
2. **[Resolved in Round 2 — Complete `draining_pumps` single-pump coverage + bounded $O(1)$ memory]:** Extended `draining_pumps` checks (`pump_alive.load(Ordering::Acquire)` -> `CoreError::Busy`) and recording across `attach_inbound_prepared`, `attach_outbound_prepared` (including `st.closing == true` pruning), `prune_closing_ports`, `find_observed_live_port`, `try_retire_if_idle`, `check_prior_registries`, `detach_scope_and_snapshot`/`unmount_from`, `shutdown_ingress`, `snapshot_live_and_retired`/`unmount_from_dropped_node`, and `adopt_from` (Step 1 `Busy` check + live-preserving merge), with lazy + amortized bounded pruning ($O(1)$ steady-state memory) and tests for same-tick `attach_outbound`, same-tick unmount+re-attach, `adopt_from`, and bounded `draining_pumps` size.
3. **[Resolved in Round 2 — `run_pump()` teardown / drop / `pump_alive` / `closed_tx` ordering]:** Initialized `pump_alive = Arc::new(AtomicBool::new(true))` at port creation, moved RAII `PumpAliveGuard` into `run_pump(self, pump_guard)`, and specified exact exit order: exit `recv()` loop -> complete teardown loop (populating `retired_slabs` and dropping permits/scopes outside locks) -> capture `final_reason` & `closed_tx = self.closed_tx.clone()` -> `drop(stop_rx); drop(self)` -> `drop(pump_guard)` (`Ordering::Release`) -> `closed_tx.send(Some(final_reason))`.
4. **[Resolved in Round 2 — `st.closing` return behavior & race-test linearization]:** Documented that `ScopeInstance::detach_datagram` and `Node::detach_datagram` return `false` without mutating `st.close_reason` when `st.closing == true`, and clarified the multi-threaded race test (deterministic `Carrier` preservation when `outbound_refs > 0` or once `st.close_reason` is set; legitimate `{Closed, Carrier}` linearization on idle-port races).
5. **[Resolved in Round 2 — Complete Section 2 rustdoc]:** Documented the same-tick `CoreError::Busy` re-attachment rule (both inbound and outbound) and shared-port `closed().await` behavior directly in the proposed rustdoc of all 3 public methods (`DatagramIngress::detach`, `ScopeInstance::detach_datagram`, `Node::detach_datagram`).

---

### Round 2 (Final)

- **Review Round:** `Round 2`
- **Reviewer Verdict:** `APPROVE` *(6/6 `PASS`)*
- **Context Isolation Attestation:** `Confirmed — Round-2 isolated read-only reviewer inspected ONLY DESIGN.md, docs/core-spec.md, crates/confluence-core/, and docs/core-prs/PR-0004-datagram-ingress-detach.md.`

#### Round 2 Per-Rubric Scores

| # | Rubric Item | Score (`PASS` / `CONCERN` / `FAIL`) | Notes |
| --- | --- | --- | --- |
| 1 | Exact Seam Failure | `PASS` | Concrete Seam 1 inbound `DatagramPort` detachment wall accurately verified in `seam/channel.rs` and `engine/datagram/port.rs`. |
| 2 | Minimal Public API Diff | `PASS` | Strictly three additive methods (`DatagramIngress::detach`, `ScopeInstance::detach_datagram`, `Node::detach_datagram`) with complete rustdoc covering same-tick `CoreError::Busy` re-attachment (inbound + outbound), shared-port `closed().await` semantics, and `st.closing == true` return behavior. |
| 3 | Generality Test | `PASS` | Three distinct consumer-agnostic outer-crate archetypes solidly substantiated. |
| 4 | Core Invariant & Spec Audit | `PASS` | All Round-1 concurrency/memory issues resolved: generation-scoped `detach()` idempotency, complete `draining_pumps` single-pump coverage with bounded $O(1)$ pruning, RAII `PumpAliveGuard` exit ordering (`drop(self)` -> `drop(pump_guard)` -> `closed_tx.send`), and zero wire/0-alloc regressions. |
| 5 | Zero-Privilege Check | `PASS` | All lifecycle contracts and edge cases are documented directly in public rustdoc across all 3 methods with zero hidden hooks or secret invariants. |
| 6 | Why Not an Outer Crate | `PASS` | Outer-crate workarounds thoroughly refuted; Verification Plan covers race linearization, same-tick inbound/outbound/unmount/`adopt_from` `Busy`, stale-detach idempotency, and bounded `draining_pumps` memory. |

### Required Revisions / Rejection Rationale

- None — approved as written (6/6 `PASS`).
- **Non-blocking implementation notes:**
  1. Ensure Lock Level 1.5 (`PortRegistry` lock) is released strictly before executing deferred drops (permits, detached `Arc<ScopeCore>`s, or `Arc<DatagramPort>`).
  2. Place the `is_pump_draining` check after `find_observed_live_port` so an already-live deduplicated port is reused without a spurious `CoreError::Busy`.
  3. Carefully preserve the `detach_scope_and_snapshot` draining-pump handoff so newly retired ports during scope unmount remain tracked in `draining_pumps` until `PumpAliveGuard` drops.

### Implementation Commit & Verification Notes

- **Implementation Commit / Diff:** Implemented in `crates/confluence-core/` (`src/engine/datagram/port.rs`, `src/host/{scope,node}.rs`, `src/lib.rs`, `tests/conformance_datagram.rs` — `DatagramIngress::detach` and `detach_datagram`, synchronized teardown & per-attachment generation tracking, multi-threaded race & 1,200-cycle `LinkId` stress tests).
- **Documentation Updated:** `docs/core-spec.md` & `docs/outer-crate-dev-guide.md` refreshed.
- **Verification Gates:**
  - `cargo test --workspace`: **231 passed** (0 failed); **22 doc-tests** passed.
  - `cargo test --workspace --all-features`: **232 passed** (0 failed); **22 doc-tests** passed.
  - `cargo check --no-default-features`: passed.
  - `cargo clippy --all-targets --all-features -- -D warnings` & `cargo clippy --all-targets --no-default-features -- -D warnings`: **0 warnings**.
  - `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --no-default-features`: **0 warnings**.
