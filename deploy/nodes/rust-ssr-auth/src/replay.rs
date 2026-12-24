use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Mutex;

use crate::{AuthError, AuthPrincipal};

struct ClientQueue {
    front: i64,
    back: i64,
    allocated: BTreeSet<u32>,
    last_update: u64,
}

impl ClientQueue {
    fn new(id: u32, now: u64) -> Self {
        Self {
            front: i64::from(id) - 64,
            back: i64::from(id) + 1,
            allocated: BTreeSet::new(),
            last_update: now,
        }
    }

    fn active(&self, now: u64) -> bool {
        now - self.last_update < 180
    }

    fn insert(&mut self, id: u32, now: u64) -> Result<(), AuthError> {
        if !self.active(now) {
            *self = Self::new(id, now);
        }
        self.last_update = now;
        let id64 = i64::from(id);
        if id64 < self.front || id64 > self.front + 0x4000 || self.allocated.contains(&id) {
            return Err(AuthError::ConnectionRejected);
        }
        self.back = self.back.max(id64 + 1);
        self.allocated.insert(id);
        while u32::try_from(self.front).is_ok_and(|front| self.allocated.contains(&front))
            || self.front + 0x1000 < self.back
        {
            if let Ok(front) = u32::try_from(self.front) {
                self.allocated.remove(&front);
            }
            self.front += 1;
        }
        Ok(())
    }
}

#[derive(Default)]
struct UserClients {
    clients: BTreeMap<u32, ClientQueue>,
    lru: VecDeque<u32>,
}

impl UserClients {
    fn touch(&mut self, id: u32) {
        self.lru.retain(|entry| *entry != id);
        self.lru.push_back(id);
    }

    fn insert(
        &mut self,
        client: u32,
        connection: u32,
        now: u64,
        limit: usize,
    ) -> Result<(), AuthError> {
        if self.clients.contains_key(&client) {
            self.touch(client);
            return self
                .clients
                .get_mut(&client)
                .ok_or(AuthError::StateUnavailable)?
                .insert(connection, now);
        }
        if self.clients.len() >= limit {
            let oldest = *self.lru.front().ok_or(AuthError::StateUnavailable)?;
            // Python LRUCache.__getitem__ refreshes ordering even on rejection.
            self.touch(oldest);
            if self
                .clients
                .get(&oldest)
                .ok_or(AuthError::StateUnavailable)?
                .active(now)
            {
                return Err(AuthError::ClientCapacity);
            }
            self.clients.remove(&oldest);
            self.lru.retain(|entry| *entry != oldest);
        }
        let mut queue = ClientQueue::new(connection, now);
        queue.insert(connection, now)?;
        self.clients.insert(client, queue);
        self.touch(client);
        Ok(())
    }
}

#[derive(Default)]
struct Store {
    users: BTreeMap<AuthPrincipal, UserClients>,
    last_time: Option<u64>,
}

impl Store {
    fn clock(&mut self, sampled: u64) -> u64 {
        // Callers sample before locking. A later sample can enter this mutex
        // first, so acquisition order is not evidence of clock rollback.
        let now = self.last_time.unwrap_or(0).max(sampled);
        self.last_time = Some(now);
        now
    }
}

/// One state per listener generation, shared by all its TCP connections.
/// No network I/O is performed while the short synchronous lock is held.
pub struct SharedAuthState {
    generation: u64,
    max_principals: usize,
    max_clients_per_user: usize,
    store: Mutex<Store>,
}

impl SharedAuthState {
    /// max_principals bounds all identities seen during this generation,
    /// including identities removed by a later account snapshot. Ordinary
    /// port-key identity consumes one slot. Slots are not silently evicted:
    /// doing so would discard replay protection while old sessions remain.
    pub fn new(
        generation: u64,
        max_principals: usize,
        max_clients_per_user: usize,
    ) -> Result<Self, AuthError> {
        if max_principals == 0 || max_clients_per_user == 0 {
            return Err(AuthError::InvalidConfig);
        }
        Ok(Self {
            generation,
            max_principals,
            max_clients_per_user,
            store: Mutex::new(Store::default()),
        })
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub(crate) fn insert(
        &self,
        principal: AuthPrincipal,
        client: u32,
        connection: u32,
        now: u64,
    ) -> Result<(), AuthError> {
        let mut store = self.store.lock().map_err(|_| AuthError::StateUnavailable)?;
        let now = store.clock(now);
        if !store.users.contains_key(&principal) && store.users.len() >= self.max_principals {
            return Err(AuthError::PrincipalCapacity);
        }
        store.users.entry(principal).or_default().insert(
            client,
            connection,
            now,
            self.max_clients_per_user,
        )
    }

    pub(crate) fn update(
        &self,
        principal: AuthPrincipal,
        client: u32,
        now: u64,
    ) -> Result<(), AuthError> {
        let mut store = self.store.lock().map_err(|_| AuthError::StateUnavailable)?;
        let now = store.clock(now);
        if let Some(user) = store.users.get_mut(&principal) {
            if let Some(queue) = user.clients.get_mut(&client) {
                queue.last_update = now;
                user.touch(client);
            }
        }
        Ok(())
    }
}
