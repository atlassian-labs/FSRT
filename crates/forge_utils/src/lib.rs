// Copyright 2022 Joshua Wong.
// SPDX-License-Identifier: Apache-2.0

use std::{fmt::Debug, hash::BuildHasherDefault};

mod sorted;
pub use sorted::{SortedMap, SortedSet};

use indexmap::{IndexMap, IndexSet};
use rustc_hash::FxHasher;

pub type FxIndexMap<K, V> = IndexMap<K, V, BuildHasherDefault<FxHasher>>;
pub type FxIndexSet<T> = IndexSet<T, BuildHasherDefault<FxHasher>>;

pub use rustc_hash::{FxHashMap, FxHashSet};

#[macro_export]
macro_rules! create_newtype {
    ($vis:vis struct $ident:ident ( $tyvis:vis $ty:ty );) => {
        #[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        $vis struct $ident($tyvis $ty);

        impl ::core::convert::From<usize> for $ident {
            fn from(n: usize) -> $ident {
                $ident(n as $ty)
            }
        }

        impl ::core::convert::From<$ident> for usize {
            fn from(id: $ident) -> usize {
                id.0 as usize
            }
        }
    };
}

/// The HTTP method of a product API request.
#[derive(Clone, Copy, Hash, PartialEq, Eq, Debug)]
pub enum RequestType {
    Get,
    Patch,
    Post,
    Put,
    Delete,
}

/// Records which of the manifest's scopes the app's product API requests use.
///
/// Lowering reports requests through this trait so that it does not depend on the crate that
/// knows the product APIs.
pub trait ScopeUsage: Debug {
    /// Marks the scopes that a request to `url` needs as used.
    fn use_scope(&mut self, url: String, request: RequestType);
    /// Marks the scopes that any request to `url` could need as used.
    fn use_all_scopes(&mut self, url: String);
    /// Marks every scope as used.
    fn clear_scopes(&mut self);
    /// Marks every scope that does not allow writes as used.
    fn clear_readonly_scopes(&mut self);
}

/// Property-name suffixes that mark a secret.
pub const DEFAULT_SECRET_SUFFIXES: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "apikey",
    "privatekey",
];

/// Suffixes that never mark a secret, such as pagination cursors.
pub const DEFAULT_EXCLUDED_SECRET_SUFFIXES: &[&str] = &["pagetoken"];
