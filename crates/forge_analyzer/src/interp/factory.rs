use std::{collections::HashMap, hint::black_box};

use forge_permission_resolver::{
    permissions_cache::CacheConfig,
    permissions_resolver::{
        PermissionHashMap, get_permission_resolver_bitbucket, get_permission_resolver_compass,
        get_permission_resolver_confluence, get_permission_resolver_jira,
        get_permission_resolver_jira_any, get_permission_resolver_jira_service_management,
        get_permission_resolver_jira_software,
    },
    permissions_resolver_compass::CompassPermissionResolver,
};
use regex::Regex;

use super::{Interp, Runner};
use crate::{
    arbitrary_code_execution::ArbitraryCodeExecutionChecker,
    checkers::{
        AuthHeaderChecker, AuthZChecker, AuthenticateChecker, PermissionChecker, SecretChecker,
        SecretLoggingChecker,
    },
    definitions::Environment,
    sql_injection::SqlInjectionChecker,
};

type RestPermissions = (PermissionHashMap, HashMap<String, Regex>);

#[derive(Default)]
struct PermissionResolvers {
    jira_any: RestPermissions,
    jira_software: RestPermissions,
    jira_service_management: RestPermissions,
    jira: RestPermissions,
    confluence: RestPermissions,
    bitbucket: RestPermissions,
    compass: CompassPermissionResolver,
}

impl PermissionResolvers {
    fn load(config: &CacheConfig) -> Self {
        Self {
            jira_any: get_permission_resolver_jira_any(config),
            jira_software: get_permission_resolver_jira_software(config),
            jira_service_management: get_permission_resolver_jira_service_management(config),
            jira: get_permission_resolver_jira(config),
            confluence: get_permission_resolver_confluence(config),
            bitbucket: get_permission_resolver_bitbucket(config),
            compass: get_permission_resolver_compass(),
        }
    }
}

/// Shared inputs for interpreters, each of which keeps its own checker state.
pub struct InterpreterFactory<'env> {
    env: &'env Environment,
    permissions: Vec<String>,
    resolvers: PermissionResolvers,
}

impl<'env> InterpreterFactory<'env> {
    pub fn new(
        env: &'env Environment,
        permissions: Vec<String>,
        permission_cache: Option<&CacheConfig>,
    ) -> Self {
        Self {
            env,
            permissions,
            resolvers: permission_cache
                .map(PermissionResolvers::load)
                .unwrap_or_default(),
        }
    }

    pub fn create<'cx, C: Runner<'cx>>(&'cx self, call_uncalled: bool) -> Interp<'cx, C> {
        let resolvers = &self.resolvers;
        Interp::new(
            self.env,
            false,
            call_uncalled,
            self.permissions.clone(),
            &resolvers.jira_any.0,
            &resolvers.jira_any.1,
            &resolvers.jira_software.0,
            &resolvers.jira_software.1,
            &resolvers.jira_service_management.0,
            &resolvers.jira_service_management.1,
            &resolvers.jira.0,
            &resolvers.jira.1,
            &resolvers.confluence.0,
            &resolvers.confluence.1,
            &resolvers.bitbucket.0,
            &resolvers.bitbucket.1,
            &resolvers.compass,
        )
    }
}

/// Compiles the interpreter of every checker in this crate, so that at `opt-level = 0`, where
/// rustc shares generics between crates, dependents link these copies instead of generating them
/// again. A checker missing from the list still works; it only makes `fsrt` slower to build.
macro_rules! instantiate_interpreters {
    ($($checker:ty),* $(,)?) => {
        #[doc(hidden)]
        pub fn instantiate_interpreters<'cx>(factory: &'cx InterpreterFactory<'_>) {
            $({
                // Only a function pointer makes the compiler generate a method's code.
                let interp: Interp<'cx, $checker> = factory.create(false);
                black_box(Interp::<'cx, $checker>::run_checker as fn(_, _, _, _, _) -> _);
                black_box(
                    Interp::<'cx, $checker>::run_checker_with_contract
                        as fn(_, _, _, _, _, _) -> _,
                );
                black_box(Interp::<'cx, $checker>::check_function as fn(_, _, _, _, _) -> _);
                drop(interp);
            })*
        }
    };
}

instantiate_interpreters!(
    ArbitraryCodeExecutionChecker,
    AuthHeaderChecker,
    AuthZChecker,
    AuthenticateChecker,
    PermissionChecker<'cx>,
    SecretChecker,
    SecretLoggingChecker,
    SqlInjectionChecker,
);
