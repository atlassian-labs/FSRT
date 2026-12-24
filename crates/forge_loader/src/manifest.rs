#![allow(dead_code, unused)]
use std::{
    borrow::Borrow,
    collections::{BTreeMap, BTreeSet, HashSet},
    hash::Hash,
    path::{Path, PathBuf},
};

use crate::{Error, ManifestError};
use forge_utils::FxHashMap;
use itertools::Itertools;
use serde::{Deserialize, Deserializer};
use serde_yaml::Value;
use tracing::trace;

#[derive(Default, Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct AuthProviders<'a> {
    #[serde(borrow)]
    auth: Vec<&'a str>,
}

// Abstracting away key, function, and resolver into a single struct for reuse whoo!
// And helper functions for ease of use
#[derive(Default, Debug, Clone, PartialEq, Eq, Deserialize, Copy)]
struct CommonKey<'a> {
    key: &'a str,
    function: Option<&'a str>,
    resolver: Option<Resolver<'a>>,
}

/// A function key and the manifest property through which it was registered.
struct FunctionProperty<'a> {
    function: &'a str,
    property: String,
}

trait HasFunctions<'a> {
    fn append_functions(&self, funcs: &mut Vec<FunctionProperty<'a>>);

    fn append_nested_functions(&self, property: &str, funcs: &mut Vec<FunctionProperty<'a>>) {
        let start = funcs.len();
        self.append_functions(funcs);
        for function in &mut funcs[start..] {
            function.property = format!("{property}.{}", function.property);
        }
    }
}

impl<'a> HasFunctions<'a> for CommonKey<'a> {
    fn append_functions(&self, funcs: &mut Vec<FunctionProperty<'a>>) {
        JustFunc {
            function: self.function,
        }
        .append_functions(funcs);
        self.resolver.append_nested_functions("resolver", funcs);
    }
}

impl<'a> HasFunctions<'a> for JustFunc<'a> {
    fn append_functions(&self, funcs: &mut Vec<FunctionProperty<'a>>) {
        funcs.extend(self.function.map(|function| FunctionProperty {
            function,
            property: "function".to_owned(),
        }));
    }
}

impl<'a> HasFunctions<'a> for Resolver<'a> {
    fn append_functions(&self, funcs: &mut Vec<FunctionProperty<'a>>) {
        JustFunc {
            function: self.function,
        }
        .append_functions(funcs);
    }
}

impl<'a, I, E: HasFunctions<'a>> HasFunctions<'a> for I
where
    for<'c> &'c I: IntoIterator<Item = &'c E>,
{
    fn append_functions(&self, funcs: &mut Vec<FunctionProperty<'a>>) {
        for value in self {
            value.append_functions(funcs);
        }
    }
}
#[derive(Default, Debug, Clone, PartialEq, Eq, Deserialize, Copy)]
pub struct Resolver<'a> {
    pub function: Option<&'a str>,
    pub method: Option<&'a str>,
    pub endpoint: Option<&'a str>,
}

// Implementing a struct for structs with 1 value (function)

#[derive(Default, Debug, Clone, PartialEq, Eq, Deserialize, Copy)]
pub struct JustFunc<'a> {
    pub function: Option<&'a str>,
}

#[derive(Default, Debug, Clone, PartialEq, Eq, Deserialize)]
struct ApiRoute<'a> {
    #[serde(default, borrow)]
    key: &'a str,
    #[serde(flatten, borrow)]
    function: JustFunc<'a>,
}

// Common Modules
#[derive(Default, Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct FunctionMod<'a> {
    pub key: &'a str,
    pub handler: &'a str,
    #[serde(borrow)]
    pub providers: Option<AuthProviders<'a>>,
}

// https://developer.atlassian.com/platform/forge/manifest-reference/modules/consumer/
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Consumer<'a> {
    key: &'a str,
    queue: &'a str,
    #[serde(default, borrow)]
    pub function: Option<&'a str>,
    #[serde(default, borrow)]
    pub resolver: Resolver<'a>,
}

// Trigger Modules
// https://developer.atlassian.com/platform/forge/manifest-reference/modules/scheduled-trigger/
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Interval {
    Hour,
    Day,
    Week,
    #[serde(rename = "fiveMinute")]
    FiveMinute,
}

// Maps to Scheduled Trigger under Common Modules
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct ScheduledTrigger<'a> {
    key: &'a str,
    #[serde(default, borrow)]
    function: Option<&'a str>,
    #[serde(default, borrow)]
    endpoint: Option<&'a str>,
    interval: Interval,
}

// Maps to Web Trigger under Common Modules
#[derive(Default, Debug, Clone, PartialEq, Eq, Deserialize, Copy)]
struct RawTrigger<'a> {
    key: &'a str,
    function: &'a str,
}

// maps to Trigger under Common Modules
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct EventTrigger<'a> {
    key: &'a str,
    #[serde(default, borrow)]
    function: Option<&'a str>,
    #[serde(default, borrow)]
    endpoint: Option<&'a str>,
    #[serde(borrow)]
    events: Vec<&'a str>,
}

// Compass Modules
#[derive(Default, Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct CompassAdminPage<'a> {
    #[serde(flatten, borrow)]
    common_keys: CommonKey<'a>,
}

#[derive(Default, Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ComponentPage<'a> {
    #[serde(flatten, borrow)]
    common_keys: CommonKey<'a>,
}
// #[derive(Default, Debug, Clone, PartialEq, Eq, Deserialize)]
// pub struct DataProvider<'a> {
//     #[serde(flatten, borrow)]
//     common_keys: CommonKey<'a>,
//     callback: Option<JustFunc<'a>>,
// }

#[derive(Default, Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct CompassGlobalPage<'a> {
    #[serde(flatten, borrow)]
    common_keys: CommonKey<'a>,
}

#[derive(Default, Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct TeamPage<'a> {
    #[serde(flatten, borrow)]
    common_keys: CommonKey<'a>,
}

// Confluence Modules
#[allow(dead_code)]
#[derive(Default, Debug, Clone, PartialEq, Eq, Deserialize)]
struct ContentAction<'a> {
    #[serde(flatten, borrow)]
    common_keys: CommonKey<'a>,
}

#[derive(Default, Debug, Clone, PartialEq, Eq, Deserialize)]
struct ContentBylineItem<'a> {
    #[serde(flatten, borrow)]
    common_keys: CommonKey<'a>,
    #[serde(default, borrow, rename = "dynamicProperties")]
    dynamic_properties: JustFunc<'a>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Copy)]
#[serde(untagged)]
#[serde(bound(deserialize = "'de: 'a"))]
enum MacroConfig<'a> {
    Enabled(bool),
    Object(JustFunc<'a>),
}

impl<'a> HasFunctions<'a> for MacroConfig<'a> {
    fn append_functions(&self, funcs: &mut Vec<FunctionProperty<'a>>) {
        if let Self::Object(config) = self {
            config.append_functions(funcs);
        }
    }
}

#[derive(Default, Debug, Clone, PartialEq, Eq, Deserialize, Copy)]
pub struct MacroMod<'a> {
    #[serde(flatten, borrow)]
    common_keys: CommonKey<'a>,
    config: Option<MacroConfig<'a>>,
    export: Option<JustFunc<'a>>,
}

// Jira Modules
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Copy)]
#[serde(untagged)]
#[serde(bound(deserialize = "'de: 'a"))]
enum LocalizedText<'a> {
    Text(&'a str),
    I18n { i18n: &'a str },
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Copy)]
pub struct JiraAdminPage<'a> {
    title: LocalizedText<'a>,
    #[serde(flatten, borrow)]
    common_keys: CommonKey<'a>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct CustomField<'a> {
    #[serde(flatten, borrow)]
    common_keys: CommonKey<'a>,
    value: Option<JustFunc<'a>>,
    edit: Option<JustFunc<'a>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct CustomFieldType<'a> {
    #[serde(flatten, borrow)]
    common_keys: CommonKey<'a>,
    value: Option<JustFunc<'a>>,
    edit: Option<JustFunc<'a>>,
    context_config: Option<JustFunc<'a>>,
}

#[derive(Default, Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct DashboardGadget<'a> {
    #[serde(flatten, borrow)]
    common_keys: CommonKey<'a>,
    edit: Option<JustFunc<'a>>,
}

#[derive(Default, Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
struct IssueClass<'a> {
    #[serde(flatten, borrow)]
    common_keys: CommonKey<'a>,
    dynamic_properties: Option<JustFunc<'a>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct UiModifications<'a> {
    #[serde(flatten, borrow)]
    common_keys: CommonKey<'a>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct WorkflowValidator<'a> {
    #[serde(flatten, borrow)]
    common_keys: CommonKey<'a>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct WorkflowPostFunction<'a> {
    #[serde(flatten, borrow)]
    common_keys: CommonKey<'a>,
}

// Jira Service Management Modules
#[derive(Default, Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AssetsImportType<'a> {
    #[serde(flatten, borrow)]
    common_keys: CommonKey<'a>,
    on_delete_import: Option<JustFunc<'a>>,
    start_import: JustFunc<'a>,
    stop_import: JustFunc<'a>,
    import_status: JustFunc<'a>,
}

// Rovo Modules
#[derive(Default, Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct RovoAgent<'a> {
    pub key: &'a str,
    pub name: &'a str,
    pub description: Option<String>,
    pub icon: Option<&'a str>,
    pub prompt: String, // as may be multiline
    #[serde(default, rename = "conversationStarters")]
    pub conversation_starters: Vec<String>,
    #[serde(default, borrow)]
    pub actions: Vec<&'a str>,
    #[serde(rename = "followUpPrompt")]
    pub follow_up_prompt: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Action<'a> {
    pub key: &'a str,
    // Action can have either an "endpoint" property or a "function" property
    #[serde(rename = "function", default)]
    pub function: Option<&'a str>,
    #[serde(rename = "endpoint", default)]
    pub endpoint: Option<&'a str>,
}

impl<'a> HasFunctions<'a> for ContentBylineItem<'a> {
    fn append_functions(&self, funcs: &mut Vec<FunctionProperty<'a>>) {
        self.common_keys.append_functions(funcs);
        self.dynamic_properties
            .append_nested_functions("dynamicProperties", funcs);
    }
}

impl<'a> HasFunctions<'a> for MacroMod<'a> {
    fn append_functions(&self, funcs: &mut Vec<FunctionProperty<'a>>) {
        self.common_keys.append_functions(funcs);
        self.config.append_nested_functions("config", funcs);
        self.export.append_nested_functions("export", funcs);
    }
}

impl<'a> HasFunctions<'a> for CustomField<'a> {
    fn append_functions(&self, funcs: &mut Vec<FunctionProperty<'a>>) {
        self.common_keys.append_functions(funcs);
        // Preserve the existing scan scope: value is included; edit is not.
        self.value.append_nested_functions("value", funcs);
    }
}

impl<'a> HasFunctions<'a> for DashboardGadget<'a> {
    fn append_functions(&self, funcs: &mut Vec<FunctionProperty<'a>>) {
        self.common_keys.append_functions(funcs);
        self.edit.append_nested_functions("edit", funcs);
    }
}

impl<'a> HasFunctions<'a> for IssueClass<'a> {
    fn append_functions(&self, funcs: &mut Vec<FunctionProperty<'a>>) {
        self.common_keys.append_functions(funcs);
        self.dynamic_properties
            .append_nested_functions("dynamicProperties", funcs);
    }
}

impl<'a> HasFunctions<'a> for UiModifications<'a> {
    fn append_functions(&self, funcs: &mut Vec<FunctionProperty<'a>>) {
        self.common_keys.append_functions(funcs);
    }
}

impl<'a> HasFunctions<'a> for AssetsImportType<'a> {
    fn append_functions(&self, funcs: &mut Vec<FunctionProperty<'a>>) {
        self.common_keys.append_functions(funcs);
        self.on_delete_import
            .append_nested_functions("onDeleteImport", funcs);
        self.stop_import
            .append_nested_functions("stopImport", funcs);
        self.start_import
            .append_nested_functions("startImport", funcs);
        self.import_status
            .append_nested_functions("importStatus", funcs);
    }
}

impl<'a> HasFunctions<'a> for WorkflowValidator<'a> {
    fn append_functions(&self, funcs: &mut Vec<FunctionProperty<'a>>) {
        // Only the resolver is user-invokable; the function runs workflow validation.
        self.common_keys
            .resolver
            .append_nested_functions("resolver", funcs);
    }
}

impl<'a> HasFunctions<'a> for Action<'a> {
    fn append_functions(&self, funcs: &mut Vec<FunctionProperty<'a>>) {
        JustFunc {
            function: self.function,
        }
        .append_functions(funcs);
    }
}

// Add more structs here for deserializing forge modules
#[derive(Default, Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ForgeModules<'a> {
    // deserializing non user-invocable modules

    // Common Modules including triggers
    #[serde(rename = "consumer", default, borrow)]
    pub consumers: Vec<Consumer<'a>>,
    #[serde(rename = "function", default, borrow)]
    pub functions: Vec<FunctionMod<'a>>,
    #[serde(rename = "webtrigger", default, borrow)]
    webtriggers: Vec<RawTrigger<'a>>,
    #[serde(rename = "trigger", default, borrow)]
    event_triggers: Vec<EventTrigger<'a>>,
    #[serde(rename = "scheduledTrigger", default, borrow)]
    scheduled_triggers: Vec<ScheduledTrigger<'a>>,
    #[serde(rename = "apiRoute", default, borrow)]
    api_routes: Vec<ApiRoute<'a>>,

    // Compass Modules
    #[serde(rename = "compass:adminPage", default, borrow)]
    compass_admin_page: Vec<CommonKey<'a>>,
    #[serde(rename = "compass:componentPage", default, borrow)]
    component_page: Vec<CommonKey<'a>>,
    #[serde(rename = "compass:globalPage", default, borrow)]
    compass_global_page: Vec<CommonKey<'a>>,
    #[serde(rename = "compass:teamPage", default, borrow)]
    team_page: Vec<CommonKey<'a>>,

    // Confluence Modules
    #[serde(rename = "confluence:contentAction", default, borrow)]
    content_action: Vec<CommonKey<'a>>,
    #[serde(rename = "confluence:contentBylineItem", default, borrow)]
    content_byline_item: Vec<ContentBylineItem<'a>>,
    #[serde(rename = "confluence:contextMenu", default, borrow)]
    context_menu: Vec<CommonKey<'a>>,
    #[serde(rename = "confluence:globalPage", default, borrow)]
    confluence_global_page: Vec<CommonKey<'a>>,
    #[serde(rename = "confluence:homepageFeed", default, borrow)]
    homepage_feed: Vec<CommonKey<'a>>,
    #[serde(rename = "confluence:spacePage", default, borrow)]
    space_page: Vec<CommonKey<'a>>,
    #[serde(rename = "confluence:spaceSettings", default, borrow)]
    space_settings: Vec<CommonKey<'a>>,
    #[serde(rename = "macro", default, borrow)]
    macros: Vec<MacroMod<'a>>,

    // Jira Modules
    #[serde(rename = "jira:adminPage", default, borrow)]
    pub jira_admin_page: Vec<JiraAdminPage<'a>>,
    #[serde(rename = "jira:customField", default, borrow)]
    pub custom_field: Vec<CustomField<'a>>,
    #[serde(rename = "jira:customFieldType", default, borrow)]
    custom_field_type: Vec<CustomFieldType<'a>>,
    #[serde(rename = "jira:dashboardBackgroundScript", default, borrow)]
    dashboard_background_script: Vec<CommonKey<'a>>,
    #[serde(rename = "jira:dashboardGadget", default, borrow)]
    dashboard_gadget: Vec<DashboardGadget<'a>>,
    #[serde(rename = "jira:globalPage", default, borrow)]
    jira_global_page: Vec<CommonKey<'a>>,
    #[serde(rename = "jira:issueAction", default, borrow)]
    issue_action: Vec<CommonKey<'a>>,
    #[serde(rename = "jira:issueContext", default, borrow)]
    issue_context: Vec<IssueClass<'a>>,
    #[serde(rename = "jira:issueGlance", default, borrow)]
    issue_glance: Vec<IssueClass<'a>>,
    #[serde(rename = "jira:issuePanel", default, borrow)]
    issue_panel: Vec<CommonKey<'a>>,
    #[serde(rename = "jira:issueViewBackgroundScript", default, borrow)]
    issue_view_background_script: Vec<CommonKey<'a>>,
    #[serde(rename = "jira:jqlFunction", default, borrow)]
    jql_function: Vec<CommonKey<'a>>,
    #[serde(rename = "jira:projectPage", default, borrow)]
    project_page: Vec<CommonKey<'a>>,
    #[serde(rename = "jira:projectSettingsPage", default, borrow)]
    project_settings_page: Vec<CommonKey<'a>>,
    #[serde(rename = "jira:uiModifications", default, borrow)]
    pub ui_modifications: Vec<UiModifications<'a>>,
    #[serde(rename = "jira:workflowValidator", default, borrow)]
    pub workflow_validator: Vec<WorkflowValidator<'a>>,
    #[serde(rename = "jira:workflowPostFunction", default, borrow)]
    pub workflow_post_function: Vec<WorkflowPostFunction<'a>>,

    // Jira Service Management Modules
    #[serde(rename = "jiraServiceManagement:assetsImportType", default, borrow)]
    assets_import_type: Vec<AssetsImportType<'a>>,
    #[serde(rename = "jiraServiceManagement:organizationPanel", default, borrow)]
    org_panel: Vec<CommonKey<'a>>,
    #[serde(rename = "jiraServiceManagement:portalFooter", default, borrow)]
    portal_footer: Vec<CommonKey<'a>>,
    #[serde(rename = "jiraServiceManagement:portalHeader", default, borrow)]
    portal_header: Vec<CommonKey<'a>>,
    #[serde(rename = "jiraServiceManagement:portalProfilePanel", default, borrow)]
    portal_profile_panel: Vec<CommonKey<'a>>,
    #[serde(
        rename = "jiraServiceManagement:portalRequestCreatePropertyPanel",
        default,
        borrow
    )]
    portal_req: Vec<CommonKey<'a>>,
    #[serde(rename = "jiraServiceManagement:portalRequestDetail", default, borrow)]
    portal_request_detail: Vec<CommonKey<'a>>,
    #[serde(
        rename = "jiraServiceManagement:portalRequestDetailPanel",
        default,
        borrow
    )]
    portal_request_detail_panel: Vec<CommonKey<'a>>,
    #[serde(
        rename = "jiraServiceManagement:portalRequestViewAction",
        default,
        borrow
    )]
    portal_request_view_action: Vec<CommonKey<'a>>,
    #[serde(rename = "jiraServiceManagement:portalSubheader", default, borrow)]
    portal_subheader: Vec<CommonKey<'a>>,
    #[serde(rename = "jiraServiceManagement:portalUserMenuAction", default, borrow)]
    portal_header_menu_action: Vec<CommonKey<'a>>,
    #[serde(rename = "jiraServiceManagement:queuePage", default, borrow)]
    queue_page: Vec<CommonKey<'a>>,

    // Rovo Modules
    #[serde(rename = "rovo:agent", default, borrow)]
    pub rovo_agent: Vec<RovoAgent<'a>>,
    #[serde(rename = "action", default, borrow)]
    pub action: Vec<Action<'a>>,

    // deserializing admin pages
    #[serde(flatten)]
    extra: FxHashMap<String, Vec<Module<'a>>>,
}

#[derive(Default, Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Content<'a> {
    #[serde(default, borrow)]
    scripts: Vec<&'a str>,
    #[serde(default, borrow)]
    styles: Vec<&'a str>,
}

#[derive(Default, Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Perms<'a> {
    #[serde(default, deserialize_with = "deserialize_scopes")]
    pub scopes: Vec<String>,
    #[serde(default, borrow)]
    content: Content<'a>,
}

fn deserialize_scopes<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: Deserializer<'de>,
{
    let value = Value::deserialize(deserializer)?;

    match value {
        Value::Null => Ok(vec![]),
        Value::Sequence(scopes) => scopes
            .into_iter()
            .map(|scope| match scope {
                Value::String(scope) => Ok(scope),
                other => Err(serde::de::Error::custom(format!(
                    "expected scope string, got {other:?}"
                ))),
            })
            .collect(),
        Value::Mapping(scopes) => scopes
            .into_iter()
            .map(|(scope, _)| match scope {
                Value::String(scope) => Ok(scope),
                other => Err(serde::de::Error::custom(format!(
                    "expected scope key string, got {other:?}"
                ))),
            })
            .collect(),
        other => Err(serde::de::Error::custom(format!(
            "expected scopes sequence or mapping, got {other:?}"
        ))),
    }
}

#[derive(Default, Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct AuthEntry {
    #[serde(default)]
    pub enabled: bool,
}

#[derive(Default, Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct RemoteAuth {
    #[serde(default, rename = "appUserToken")]
    pub app_user_token: Option<AuthEntry>,

    #[serde(default, rename = "appSystemToken")]
    pub app_system_token: Option<AuthEntry>,
}

#[derive(Default, Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Remotes {
    #[serde(default)]
    pub key: String,

    #[serde(default)]
    pub auth: Option<RemoteAuth>,

    #[serde(default)]
    pub operations: Vec<String>,
}

impl Remotes {
    pub fn contains_auth(&self) -> bool {
        self.auth.is_some()
    }

    pub fn passes_user_auth(&self) -> bool {
        let Some(auth) = &self.auth else { return false };

        let Some(user_auth) = &auth.app_user_token else {
            return false;
        };

        user_auth.enabled
    }

    pub fn passes_system_auth(&self) -> bool {
        let Some(auth) = &self.auth else { return false };

        let Some(system_auth) = &auth.app_system_token else {
            return false;
        };

        system_auth.enabled
    }
}

#[derive(Default, Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Providers {
    #[serde(default)]
    pub auth: Option<Vec<OAuthProvider>>,
}

#[derive(Default, Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct OAuthProvider {
    pub key: String,
    #[serde(default)]
    pub actions: Option<OAuthActions>,
}

#[derive(Default, Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct OAuthActions {
    #[serde(default)]
    pub authorization: Option<AuthorizationAction>,
    #[serde(default)]
    pub exchange: Option<ExchangeAction>,
    #[serde(default)]
    pub refresh: Option<RefreshAction>,
}

#[derive(Default, Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct AuthorizationAction {
    #[serde(default, rename = "queryParameters")]
    pub query_params: Option<FxHashMap<String, String>>,
}

#[derive(Default, Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ExchangeAction {
    #[serde(default)]
    pub overrides: Option<OAuthOverride>,
}

#[derive(Default, Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct RefreshAction {
    #[serde(default)]
    pub overrides: Option<OAuthOverride>,
}

#[derive(Default, Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct OAuthOverride {
    #[serde(default)]
    pub headers: Option<FxHashMap<String, String>>,
    #[serde(default)]
    pub body: Option<FxHashMap<String, String>>,
}

impl OAuthProvider {
    fn parse_for_secrets(
        &self,
        map: &FxHashMap<String, String>,
        path: &str,
        sensitive_keywords: &[&str],
        secrets: &mut Vec<String>,
    ) {
        for (key, value) in map {
            if sensitive_keywords
                .iter()
                .any(|s| key.to_lowercase().contains(s))
                && is_hardcoded_variable(value)
            {
                secrets.push(format!("{}.{}", path, key));
            }
        }
    }

    fn parse_overrides_for_secrets(
        &self,
        overrides: &OAuthOverride,
        path: &str,
        sensitive_keywords: &[&str],
        secrets: &mut Vec<String>,
    ) {
        if let Some(headers) = &overrides.headers {
            self.parse_for_secrets(
                headers,
                &format!("{}.headers", path),
                sensitive_keywords,
                secrets,
            );
        }
        if let Some(body) = &overrides.body {
            self.parse_for_secrets(body, &format!("{}.body", path), sensitive_keywords, secrets);
        }
    }

    pub fn find_hardcoded_secrets(&self) -> Vec<String> {
        let mut secrets = Vec::new();
        let sensitive_keywords = [
            "secret",
            "token",
            "password",
            "authorization",
            "api-key",
            "apikey",
            "credential",
        ];

        if let Some(actions) = &self.actions {
            // Checking if there are hardcoded secrets in the query parameters
            if let Some(authorization) = &actions.authorization
                && let Some(query_params) = &authorization.query_params
            {
                self.parse_for_secrets(
                    query_params,
                    &format!(
                        "providers.auth[{}].actions.authorization.queryParams",
                        self.key
                    ),
                    &sensitive_keywords,
                    &mut secrets,
                );
            }
            // Checking if there are hardcoded secrets in the exchange action
            if let Some(exchange) = &actions.exchange
                && let Some(overrides) = &exchange.overrides
            {
                self.parse_overrides_for_secrets(
                    overrides,
                    &format!("providers.auth[{}].actions.exchange.overrides", self.key),
                    &sensitive_keywords,
                    &mut secrets,
                );
            }

            // Checking if there are hardcoded secrets in the refresh action
            if let Some(refresh) = &actions.refresh
                && let Some(overrides) = &refresh.overrides
            {
                self.parse_overrides_for_secrets(
                    overrides,
                    &format!("providers.auth[{}].actions.refresh.overrides", self.key),
                    &sensitive_keywords,
                    &mut secrets,
                );
            }
        }

        secrets
    }
}

#[derive(Default, Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct AppInfo<'a> {
    pub name: Option<&'a str>,
    pub id: &'a str,
    #[serde(default, borrow)]
    pub runtime: Option<Runtime<'a>>,
}

#[derive(Default, Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Runtime<'a> {
    pub name: Option<&'a str>,
}

#[derive(Default, Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Module<'a> {
    #[serde(default, borrow)]
    pub function: Option<&'a str>,
    #[serde(default)]
    pub resolver: Option<Resolver<'a>>,
    #[serde(flatten)]
    extra: FxHashMap<String, serde_yaml::Value>,
}

#[derive(Default, Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Resource<'a> {
    pub key: &'a str,
    pub path: String,
}

/// The representation of a Forge app's `manifest.yml`
///
/// Contains the [properties] that are needed to find function entrypoints
///
/// [properties]: https://developer.atlassian.com/platform/forge/manifest-reference/
#[derive(Default, Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ForgeManifest<'a> {
    #[serde(borrow)]
    pub app: AppInfo<'a>,
    #[serde(borrow)]
    pub modules: ForgeModules<'a>,
    #[serde(default, borrow)]
    pub permissions: Perms<'a>,
    pub remotes: Option<Vec<Remotes>>,
    #[serde(default, borrow)]
    pub resources: Vec<Resource<'a>>,
    #[serde(default)]
    pub providers: Option<Providers>,
}

impl<'a> ForgeManifest<'a> {
    /// Parses the text of a `manifest.yml`. Callers use this instead of `serde_yaml` directly so
    /// that the deserializer is compiled here only.
    pub fn from_yaml(text: &'a str) -> Result<Self, ManifestError> {
        serde_yaml::from_str(text)
    }

    pub fn create_manifest_with_func_mod(function_mod: FunctionMod<'a>) -> Self {
        let mut forge_manifest_test = ForgeManifest::default();
        forge_manifest_test.modules.functions.push(function_mod);
        forge_manifest_test
    }
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct Resolved;
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct Unresolved;

#[derive(Default, Debug, Clone, PartialEq, Eq)]
pub struct FunctionRef<'a, S = Unresolved> {
    func: &'a str,
    key: &'a str,
    path: PathBuf,
    status: S,
}

// Add an extra variant to the FunctionTy enum for non user invocable functions
// Indirect: functions indirectly invoked by user :O So kewl.
// TODO: change this to struct with bools
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FunctionTy<T> {
    Invokable(T),
    WebTrigger(T),
}

/// Why a manifest registration makes a function an analyzable entrypoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum BindingKind {
    Invokable,
    WebTrigger,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ModuleBinding<'a> {
    pub module_type: &'static str,
    pub key: &'a str,
    pub property: String,
    pub kind: BindingKind,
}

#[derive(Default)]
struct FunctionBindings<'a>(BTreeMap<&'a str, BTreeSet<ModuleBinding<'a>>>);

impl<'a> FunctionBindings<'a> {
    fn add(&mut self, module_type: &'static str, key: &'a str, value: &impl HasFunctions<'a>) {
        self.record(module_type, key, BindingKind::Invokable, value);
    }

    fn record(
        &mut self,
        module_type: &'static str,
        key: &'a str,
        kind: BindingKind,
        value: &impl HasFunctions<'a>,
    ) {
        let mut functions = Vec::new();
        value.append_functions(&mut functions);
        for function in functions {
            self.0
                .entry(function.function)
                .or_default()
                .insert(ModuleBinding {
                    module_type,
                    key,
                    property: function.property,
                    kind,
                });
        }
    }

    fn common(&mut self, module_type: &'static str, modules: &[CommonKey<'a>]) {
        for module in modules {
            self.add(module_type, module.key, module);
        }
    }

    fn bindings(&self, function: &str) -> Vec<ModuleBinding<'a>> {
        self.0
            .get(function)
            .into_iter()
            .flatten()
            .cloned()
            .collect()
    }
}

// Struct used for tracking what scan a function requires.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entrypoint<'a, S = Unresolved> {
    pub function: FunctionRef<'a, S>,
    pub handler: &'a str,
    pub module_bindings: Vec<ModuleBinding<'a>>,
    pub invokable: bool,
    pub web_trigger: bool,
    pub admin: bool,
    pub product_events: Vec<&'a str>,
    pub scheduled: bool,
}

impl<T> AsRef<T> for FunctionTy<T> {
    #[inline]
    fn as_ref(&self) -> &T {
        match self {
            FunctionTy::Invokable(t) | FunctionTy::WebTrigger(t) => t,
        }
    }
}

impl<'a> ForgeModules<'a> {
    // TODO: function returns iterator where each item is some specified type.
    pub fn into_analyzable_functions(self) -> impl Iterator<Item = Entrypoint<'a>> {
        // destructuring ForgeModules to remember to add new modules to this
        let Self {
            webtriggers,
            custom_field,
            consumers,
            functions,
            event_triggers,
            scheduled_triggers,
            api_routes,
            compass_admin_page,
            component_page,
            compass_global_page,
            team_page,
            content_action,
            content_byline_item,
            context_menu,
            confluence_global_page,
            homepage_feed,
            space_page,
            space_settings,
            macros,
            jira_admin_page,
            custom_field_type: _,
            dashboard_background_script,
            dashboard_gadget,
            jira_global_page,
            issue_action,
            issue_context,
            issue_glance,
            issue_panel,
            issue_view_background_script,
            jql_function,
            project_page,
            project_settings_page,
            ui_modifications,
            workflow_validator,
            workflow_post_function: _,
            assets_import_type,
            extra: _,
            org_panel,
            portal_footer,
            portal_header,
            portal_profile_panel,
            portal_req,
            portal_request_detail,
            portal_request_detail_panel,
            portal_request_view_action,
            portal_subheader,
            queue_page,
            portal_header_menu_action,
            rovo_agent: _,
            action,
        } = self;

        let mut bindings = FunctionBindings::default();
        for trigger in webtriggers {
            bindings.record(
                "webtrigger",
                trigger.key,
                BindingKind::WebTrigger,
                &JustFunc {
                    function: Some(trigger.function),
                },
            );
        }
        for route in api_routes {
            bindings.add("apiRoute", route.key, &route.function);
        }
        bindings.common("compass:adminPage", &compass_admin_page);
        bindings.common("compass:componentPage", &component_page);
        bindings.common("compass:globalPage", &compass_global_page);
        bindings.common("compass:teamPage", &team_page);
        bindings.common("confluence:contentAction", &content_action);
        bindings.common("confluence:contextMenu", &context_menu);
        bindings.common("confluence:globalPage", &confluence_global_page);
        bindings.common("confluence:homepageFeed", &homepage_feed);
        bindings.common("confluence:spacePage", &space_page);
        bindings.common("confluence:spaceSettings", &space_settings);
        bindings.common(
            "jira:dashboardBackgroundScript",
            &dashboard_background_script,
        );
        bindings.common("jira:globalPage", &jira_global_page);
        bindings.common("jira:issueAction", &issue_action);
        bindings.common("jira:issuePanel", &issue_panel);
        bindings.common(
            "jira:issueViewBackgroundScript",
            &issue_view_background_script,
        );
        bindings.common("jira:jqlFunction", &jql_function);
        bindings.common("jira:projectPage", &project_page);
        bindings.common("jira:projectSettingsPage", &project_settings_page);
        bindings.common("jiraServiceManagement:organizationPanel", &org_panel);
        bindings.common("jiraServiceManagement:portalFooter", &portal_footer);
        bindings.common("jiraServiceManagement:portalHeader", &portal_header);
        bindings.common(
            "jiraServiceManagement:portalProfilePanel",
            &portal_profile_panel,
        );
        bindings.common(
            "jiraServiceManagement:portalRequestCreatePropertyPanel",
            &portal_req,
        );
        bindings.common(
            "jiraServiceManagement:portalRequestDetail",
            &portal_request_detail,
        );
        bindings.common(
            "jiraServiceManagement:portalRequestDetailPanel",
            &portal_request_detail_panel,
        );
        bindings.common(
            "jiraServiceManagement:portalRequestViewAction",
            &portal_request_view_action,
        );
        bindings.common("jiraServiceManagement:portalSubheader", &portal_subheader);
        bindings.common(
            "jiraServiceManagement:portalUserMenuAction",
            &portal_header_menu_action,
        );
        bindings.common("jiraServiceManagement:queuePage", &queue_page);
        for module in content_byline_item {
            bindings.add(
                "confluence:contentBylineItem",
                module.common_keys.key,
                &module,
            );
        }
        for module in macros {
            bindings.add("macro", module.common_keys.key, &module);
        }
        for module in custom_field {
            bindings.add("jira:customField", module.common_keys.key, &module);
        }
        for module in dashboard_gadget {
            bindings.add("jira:dashboardGadget", module.common_keys.key, &module);
        }
        for module in issue_context {
            bindings.add("jira:issueContext", module.common_keys.key, &module);
        }
        for module in issue_glance {
            bindings.add("jira:issueGlance", module.common_keys.key, &module);
        }
        for module in ui_modifications {
            bindings.add("jira:uiModifications", module.common_keys.key, &module);
        }
        for module in assets_import_type {
            bindings.add(
                "jiraServiceManagement:assetsImportType",
                module.common_keys.key,
                &module,
            );
        }
        for module in workflow_validator {
            bindings.add("jira:workflowValidator", module.common_keys.key, &module);
        }
        for action in action {
            bindings.add("action", action.key, &action);
        }

        functions.into_iter().flat_map(move |func| {
            let module_bindings = bindings.bindings(func.key);
            let web_trigger = module_bindings
                .iter()
                .any(|binding| binding.kind == BindingKind::WebTrigger);
            let invokable = module_bindings
                .iter()
                .any(|binding| binding.kind == BindingKind::Invokable);
            // this checks whether the function being scanned is being used in an admin module. Rn it only checks for jira_admin page module.
            // optionally: compass:adminPage could also be considered.
            let admin = jira_admin_page
                .iter()
                .any(|admin_function| admin_function.common_keys.function == Some(func.key))
                || compass_admin_page
                    .iter()
                    .any(|admin_function| admin_function.function == Some(func.key));

            let function_key = func.key;
            Ok::<_, Error>(Entrypoint {
                handler: func.handler,
                module_bindings,
                function: FunctionRef::try_from(func)?,
                invokable,
                web_trigger,
                admin,
                product_events: event_triggers
                    .iter()
                    .filter(|trigger| trigger.function == Some(function_key))
                    .flat_map(|trigger| trigger.events.iter().copied())
                    .collect(),
                scheduled: scheduled_triggers
                    .iter()
                    .any(|trigger| trigger.function == Some(function_key)),
            })
        })
    }
}

impl<S> FunctionRef<'_, S> {
    const VALID_EXTS: [&'static str; 4] = ["jsx", "tsx", "ts", "js"];
}

impl<'a> FunctionRef<'a> {
    pub fn try_resolve<P>(
        self,
        paths: &HashSet<P>,
        working_dir: &Path,
    ) -> Result<FunctionRef<'a, Resolved>, Error>
    where
        P: Borrow<Path> + Eq + Hash,
    {
        Self::VALID_EXTS
            .iter()
            .find_map(|&ext| {
                let path = working_dir.join(self.path.with_extension(ext));
                trace!(?path);
                paths.contains(&path).then_some(FunctionRef {
                    func: self.func,
                    key: self.key,
                    path,
                    status: Resolved,
                })
            })
            .ok_or_else(|| Error::FileNotFound {
                function: self.func.to_owned(),
                path: self.path.to_owned(),
            })
    }
}

impl<'a, Resolved> FunctionRef<'a, Resolved> {
    pub fn key(&self) -> &'a str {
        self.key
    }

    #[inline]
    pub fn into_func_path(self) -> (&'a str, PathBuf) {
        (self.func, self.path)
    }
}

impl<'a> TryFrom<FunctionMod<'a>> for FunctionRef<'a> {
    type Error = Error;

    fn try_from(func_handler: FunctionMod<'a>) -> Result<Self, Self::Error> {
        let (file, func) = func_handler
            .handler
            .splitn(2, '.')
            .collect_tuple()
            .ok_or_else(|| Error::InvalidFuncHandler(func_handler.key.to_owned()))?;
        let mut path = PathBuf::from("src");
        path.push(file);
        Ok(Self {
            func,
            key: func_handler.key,
            path,
            status: Unresolved,
        })
    }
}

fn is_hardcoded_variable(value: &str) -> bool {
    if let Some(start) = value.find("{{") {
        !(value[start + 2..].contains("}}"))
    } else {
        true
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod invocation_metadata_tests;
