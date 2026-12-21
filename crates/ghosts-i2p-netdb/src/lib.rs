//! Network database primitives: store, Kademlia routing, lookup, profiles,
//! reseed and trust selection.
//!
//! # Overview
//!
//! I2P routers discover peers and LeaseSets through a distributed hash table
//! (the NetDb). This crate keeps the addressing, validation and state-machine
//! logic testable offline: no sockets are opened and no bootstrap happens
//! implicitly. Modules cover Kademlia distance/routing tables ([`dht`]),
//! validated record storage ([`store`]), request/publication coordination
//! ([`requests`], [`publication`]), peer profiles and selection ([`profiles`],
//! [`selection`]), signed SU3/ZIP/HTTPS reseed policy ([`reseed`]) and router
//! family trust ([`family`]).
//!
//! For newcomers: a good entry point is [`store`] (what records are accepted
//! and why) followed by [`dht`] (how closest peers are found). Live networking
//! composition belongs to the daemon and `ghosts-i2p-transport`; hard limits and
//! parsing helpers come from `ghosts-i2p-core`.
pub mod dht;
pub mod family;
pub mod profiles;
pub mod publication;
pub mod requests;
pub mod reseed;
pub mod selection;
pub mod store;
