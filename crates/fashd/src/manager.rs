use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::Duration;

use fash_proto::{SessionInfo, SignalKind};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

use crate::config::PtySettings;
use crate::lock;
use crate::read;
use crate::session::{Session, SessionError, SpawnOptions};
use crate::write;

/// Default columns/rows for a pre-warmed shell before it is attached.
const WARM_COLS: u16 = 80;
const WARM_ROWS: u16 = 24;

#[derive(Debug, thiserror::Error)]
pub enum ManagerError {
    #[error("session not found: {0}")]
    NotFound(String),
    #[error("maximum sessions ({0}) reached")]
    LimitReached(usize),
    #[error("invalid session name")]
    InvalidName,
    #[error(transparent)]
    Session(#[from] SessionError),
}

enum Acquired {
    Warm(Arc<Session>),
    Spawned,
}

/// Owns the live session registry and the pre-warmed shell pool.
pub struct SessionManager {
    settings: PtySettings,
    sessions: RwLock<HashMap<String, Arc<Session>>>,
    pool: Mutex<VecDeque<Arc<Session>>>,
    live_count: AtomicUsize,
    activation_seq: AtomicU64,
    attachment_seq: AtomicU64,
    notify: Arc<Notify>,
    cancel: CancellationToken,
    replenisher: Mutex<Option<tokio::task::JoinHandle<()>>>,
    self_weak: RwLock<Weak<Self>>,
}

impl SessionManager {
    /// Create the manager, pre-warm the configured number of shells, and
    /// start the background replenisher.
    pub async fn start(settings: PtySettings) -> Arc<Self> {
        let manager = Arc::new(Self {
            settings,
            sessions: RwLock::new(HashMap::new()),
            pool: Mutex::new(VecDeque::new()),
            live_count: AtomicUsize::new(0),
            activation_seq: AtomicU64::new(1),
            attachment_seq: AtomicU64::new(1),
            notify: Arc::new(Notify::new()),
            cancel: CancellationToken::new(),
            replenisher: Mutex::new(None),
            self_weak: RwLock::new(Weak::new()),
        });
        *write(&manager.self_weak) = Arc::downgrade(&manager);

        manager.fill_pool().await;

        let weak: Weak<Self> = Arc::downgrade(&manager);
        let cancel = manager.cancel.clone();
        let notify = manager.notify.clone();
        let handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = notify.notified() => {}
                }
                let Some(mgr) = weak.upgrade() else {
                    break;
                };
                mgr.fill_pool().await;
            }
        });
        {
            let mut slot = lock(&manager.replenisher);
            *slot = Some(handle);
        }
        manager
    }

    pub fn settings(&self) -> &PtySettings {
        &self.settings
    }

    pub fn cancellation_token(&self) -> CancellationToken {
        self.cancel.clone()
    }

    pub fn warm_count(&self) -> usize {
        let pool = lock(&self.pool);
        pool.iter().filter(|s| !s.is_exited()).count()
    }

    pub fn live_count(&self) -> usize {
        self.live_count.load(Ordering::Acquire)
    }

    pub fn notify_pool(&self) {
        self.notify.notify_one();
    }

    fn try_reserve_slot(&self) -> bool {
        let mut cur = self.live_count.load(Ordering::Acquire);
        loop {
            if cur >= self.settings.max_sessions {
                return false;
            }
            match self.live_count.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }

    fn release_slot(&self) {
        let prev = self.live_count.fetch_sub(1, Ordering::AcqRel);
        debug_assert!(prev > 0, "live_count underflow");
        self.notify.notify_one();
    }

    fn spawn_options(&self, cols: u16, rows: u16) -> SpawnOptions {
        SpawnOptions {
            shell: self.settings.shell.clone(),
            user: self.settings.user.clone(),
            default_term: self.settings.default_term.clone(),
            replay_buffer_bytes: self.settings.replay_buffer_bytes,
            cols,
            rows,
        }
    }

    /// Spawn a session without holding the live-slot reservation. Used for
    /// pre-warming.
    async fn spawn_warm_reserved(&self) -> Result<Arc<Session>, SessionError> {
        let opts = self.spawn_options(WARM_COLS, WARM_ROWS);
        match Session::spawn(opts).await {
            Ok(session) => {
                {
                    let mut pool = lock(&self.pool);
                    if session.is_exited() {
                        drop(pool);
                        self.release_slot();
                        return Err(SessionError::Closed);
                    }
                    pool.push_back(session.clone());
                }
                self.spawn_monitor(&session);
                Ok(session)
            }
            Err(e) => {
                self.release_slot();
                Err(e)
            }
        }
    }

    async fn fill_pool(&self) {
        loop {
            let need = {
                let pool = lock(&self.pool);
                let alive = pool.iter().filter(|s| !s.is_exited()).count();
                alive < self.settings.prewarm_count
            };
            if !need {
                break;
            }
            if !self.try_reserve_slot() {
                break;
            }
            match self.spawn_warm_reserved().await {
                Ok(_) => {}
                Err(e) => {
                    tracing::warn!("failed to pre-warm shell: {e}");
                    tokio::time::sleep(Duration::from_millis(250)).await;
                    break;
                }
            }
        }
    }

    fn spawn_monitor(&self, session: &Arc<Session>) {
        let weak = read(&self.self_weak).clone();
        let session = session.clone();
        tokio::spawn(async move {
            let mut rx = session.exit_receiver();
            // If the sender is dropped without a value, treat it as exited too.
            let _ = rx.wait_for(|code| code.is_some()).await;
            if let Some(mgr) = weak.upgrade() {
                mgr.remove_session_id(session.id());
            }
        });
    }

    /// Remove a session from whichever container holds it and release its live
    /// slot exactly once. Lock order is always pool -> registry.
    fn remove_session_id(&self, id: &str) -> bool {
        let removed = {
            let mut pool = lock(&self.pool);
            let mut map = write(&self.sessions);
            let mut removed = false;
            if let Some(pos) = pool.iter().position(|s| s.id() == id) {
                pool.remove(pos);
                removed = true;
            }
            if map.remove(id).is_some() {
                removed = true;
            }
            removed
        };
        if removed {
            self.release_slot();
        }
        removed
    }

    /// Atomically move a pre-warmed session out of the pool and into the
    /// registry. If the pool is empty, reserve a slot for a fresh spawn.
    fn acquire_for_new(&self) -> Result<Acquired, ManagerError> {
        let mut pool = lock(&self.pool);
        while let Some(session) = pool.pop_front() {
            if session.is_exited() {
                // This session was still accounted for in the pool; we own its
                // slot now and must release it.
                self.live_count.fetch_sub(1, Ordering::AcqRel);
                continue;
            }
            {
                let mut map = write(&self.sessions);
                if session.is_exited() {
                    self.live_count.fetch_sub(1, Ordering::AcqRel);
                    continue;
                }
                map.insert(session.id().to_string(), session.clone());
            }
            drop(pool);
            self.notify.notify_one();
            return Ok(Acquired::Warm(session));
        }
        drop(pool);
        if self.try_reserve_slot() {
            Ok(Acquired::Spawned)
        } else {
            Err(ManagerError::LimitReached(self.settings.max_sessions))
        }
    }

    async fn create_acquired(
        &self,
        acquired: Acquired,
        cols: u16,
        rows: u16,
    ) -> Result<Arc<Session>, ManagerError> {
        match acquired {
            Acquired::Warm(session) => {
                if let Err(e) = session.resize(cols, rows) {
                    tracing::debug!("resize of warmed session failed: {e}");
                }
                Ok(session)
            }
            Acquired::Spawned => {
                let opts = self.spawn_options(cols, rows);
                match Session::spawn(opts).await {
                    Ok(session) => {
                        let inserted = {
                            let _pool = lock(&self.pool);
                            let mut map = write(&self.sessions);
                            if session.is_exited() {
                                false
                            } else {
                                map.insert(session.id().to_string(), session.clone());
                                true
                            }
                        };
                        if !inserted {
                            self.release_slot();
                            return Err(ManagerError::Session(SessionError::Closed));
                        }
                        self.spawn_monitor(&session);
                        Ok(session)
                    }
                    Err(e) => {
                        self.release_slot();
                        Err(e.into())
                    }
                }
            }
        }
    }

    fn next_activation_seq(&self) -> u64 {
        self.activation_seq.fetch_add(1, Ordering::AcqRel)
    }

    pub fn next_attachment_id(&self) -> u64 {
        self.attachment_seq.fetch_add(1, Ordering::AcqRel)
    }

    async fn create_named(
        &self,
        name: String,
        cols: u16,
        rows: u16,
    ) -> Result<Arc<Session>, ManagerError> {
        if name.trim().is_empty() {
            return Err(ManagerError::InvalidName);
        }
        let acquired = self.acquire_for_new()?;
        let session = self.create_acquired(acquired, cols, rows).await?;
        let seq = self.next_activation_seq();
        session.activate(name, seq);
        Ok(session)
    }

    /// Resolve an `AttachOrCreate` request according to the protocol rules.
    pub async fn attach_or_create(
        &self,
        session_id: Option<String>,
        name: Option<String>,
        cols: u16,
        rows: u16,
    ) -> Result<Arc<Session>, ManagerError> {
        if let Some(id) = session_id {
            let session = {
                let map = read(&self.sessions);
                map.get(&id).cloned()
            };
            let session = session.ok_or_else(|| ManagerError::NotFound(id.clone()))?;
            if session.is_exited() {
                return Err(ManagerError::NotFound(id));
            }
            if let Err(e) = session.resize(cols, rows) {
                tracing::debug!("resize on attach failed: {e}");
            }
            session.mark_recent(self.next_activation_seq());
            return Ok(session);
        }

        if let Some(name) = name {
            return self.create_named(name, cols, rows).await;
        }

        // Attach to the most recently used live session, or create one.
        let newest = {
            let map = read(&self.sessions);
            let mut best: Option<(u64, Arc<Session>)> = None;
            for session in map.values() {
                if session.is_exited() {
                    continue;
                }
                let seq = session.activation_seq();
                if best.as_ref().map(|(s, _)| seq > *s).unwrap_or(true) {
                    best = Some((seq, session.clone()));
                }
            }
            best.map(|(_, s)| s)
        };
        if let Some(session) = newest {
            if let Err(e) = session.resize(cols, rows) {
                tracing::debug!("resize on attach failed: {e}");
            }
            session.mark_recent(self.next_activation_seq());
            return Ok(session);
        }

        let acquired = self.acquire_for_new()?;
        let session = self.create_acquired(acquired, cols, rows).await?;
        let default_name = format!("session-{}", session.id());
        let seq = self.next_activation_seq();
        session.activate(default_name, seq);
        Ok(session)
    }

    /// Attach to an existing session resolved by exact id or latest name.
    pub async fn attach_target(
        &self,
        target: &str,
        cols: u16,
        rows: u16,
    ) -> Result<Arc<Session>, ManagerError> {
        let session = self
            .resolve_target(target)
            .ok_or_else(|| ManagerError::NotFound(target.to_string()))?;
        if session.is_exited() {
            return Err(ManagerError::NotFound(target.to_string()));
        }
        if let Err(e) = session.resize(cols, rows) {
            tracing::debug!("resize on attach failed: {e}");
        }
        session.mark_recent(self.next_activation_seq());
        Ok(session)
    }

    pub async fn list(&self) -> Vec<SessionInfo> {
        let sessions: Vec<Arc<Session>> = {
            let map = read(&self.sessions);
            map.values().cloned().collect()
        };
        let mut infos: Vec<SessionInfo> = sessions
            .iter()
            .filter(|s| !s.is_exited())
            .map(|s| s.info())
            .collect();
        infos.sort_by(|a, b| a.id.cmp(&b.id));
        infos
    }

    fn resolve_target(&self, target: &str) -> Option<Arc<Session>> {
        let map = read(&self.sessions);
        if let Some(session) = map.get(target) {
            if !session.is_exited() {
                return Some(session.clone());
            }
        }
        let mut best: Option<(u64, Arc<Session>)> = None;
        for session in map.values() {
            if session.is_exited() {
                continue;
            }
            if session.name() == target {
                let seq = session.activation_seq();
                if best.as_ref().map(|(s, _)| seq > *s).unwrap_or(true) {
                    best = Some((seq, session.clone()));
                }
            }
        }
        best.map(|(_, session)| session)
    }

    pub async fn kill_session(&self, target: &str) -> Result<(), ManagerError> {
        let session = self
            .resolve_target(target)
            .ok_or_else(|| ManagerError::NotFound(target.to_string()))?;
        let id = session.id().to_string();
        let _code = session.kill().await;
        self.remove_session_id(&id);
        Ok(())
    }

    pub fn send_urgent(&self, session: &Session, kind: SignalKind) -> Result<(), SessionError> {
        session.send_urgent(kind)
    }

    /// Terminate every pooled and registered session and wait for reaping.
    pub async fn shutdown(&self) {
        self.cancel.cancel();
        let mut sessions: Vec<Arc<Session>> = Vec::new();
        {
            let pool = lock(&self.pool);
            sessions.extend(pool.iter().cloned());
        }
        {
            let map = read(&self.sessions);
            for session in map.values() {
                if !sessions.iter().any(|s| s.id() == session.id()) {
                    sessions.push(session.clone());
                }
            }
        }
        for session in sessions {
            let id = session.id().to_string();
            let _ = tokio::time::timeout(Duration::from_secs(2), session.kill()).await;
            self.remove_session_id(&id);
        }
        // Ensure subsequent lookups see an empty registry and pool.
        {
            let mut pool = lock(&self.pool);
            let mut map = write(&self.sessions);
            pool.clear();
            map.clear();
        }
        if let Some(handle) = lock(&self.replenisher).take() {
            handle.abort();
        }
    }
}
