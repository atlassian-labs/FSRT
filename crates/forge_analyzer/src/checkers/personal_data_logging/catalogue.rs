//! The catalogue of known personal-data sources, loaded from
//! `personal_data_catalogue.yaml`.
//!
//! A catalogue that does not validate does not load, and a test loads the one
//! the scanner ships, so a row with no evidence URL never reaches a scan.

use std::{collections::BTreeMap, sync::LazyLock};

use serde::Deserialize;

use super::PersonalDataKind;

/// An index into the catalogue's shapes. A set of shapes is a `u64` bit set, so
/// a catalogue has at most 64.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct ShapeId(u8);

pub(super) const MAX_SHAPES: usize = 64;

impl ShapeId {
    pub(super) const fn bit(self) -> u64 {
        1 << self.0
    }
}

/// The shapes in a bit set, in id order.
pub(super) fn shapes_in(set: u64) -> impl Iterator<Item = ShapeId> {
    (0..MAX_SHAPES as u8)
        .filter(move |&index| set & (1 << index) != 0)
        .map(ShapeId)
}

/// An index into the catalogue's rows.
pub(super) type RowId = u16;

/// What an entrypoint's argument is, by how the platform invokes the entrypoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
pub(super) enum Seed {
    /// The first argument of a resolver callback: `{ payload, context }`.
    #[serde(rename = "resolver-callback-0")]
    ResolverCallback0,
    /// The second argument of a Forge function: its context.
    #[serde(rename = "function-1")]
    Function1,
    /// The first argument of a web trigger function: the request.
    #[serde(rename = "web-trigger-0")]
    WebTrigger0,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum KindName {
    Name,
    Email,
    AccountId,
    Ugc,
}

impl From<KindName> for PersonalDataKind {
    fn from(kind: KindName) -> Self {
        match kind {
            KindName::Name => Self::Name,
            KindName::Email => Self::Email,
            KindName::AccountId => Self::AccountId,
            KindName::Ugc => Self::Ugc,
        }
    }
}

/// How a row is known.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(super) enum Basis {
    /// A documentation page says it.
    Doc,
    /// Read from a sample or from field ids: re-check when the page changes.
    Inferred,
}

impl Basis {
    fn label(self) -> &'static str {
        match self {
            Self::Doc => "doc",
            Self::Inferred => "inferred",
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCatalogue {
    version: u32,
    shapes: Vec<RawShape>,
    seeds: Vec<RawSeed>,
    events: Vec<RawEvents>,
    rows: Vec<RawRow>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawShape {
    id: String,
    label: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSeed {
    selector: Seed,
    shape: String,
    #[serde(default)]
    evidence: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEvents {
    names: Vec<String>,
    shapes: Vec<String>,
    #[serde(default)]
    evidence: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRow {
    shape: String,
    name: String,
    child: Option<String>,
    kind: Option<KindName>,
    #[serde(default)]
    app_defined: bool,
    basis: Basis,
    #[serde(default)]
    evidence: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Target {
    /// The property holds an object of another shape.
    Child(ShapeId),
    /// The property holds personal data of a kind.
    Kind(PersonalDataKind),
}

#[derive(Clone, Debug)]
pub(super) struct Row {
    pub(super) shape: ShapeId,
    pub(super) name: String,
    pub(super) target: Target,
    pub(super) app_defined: bool,
    pub(super) basis: Basis,
    pub(super) evidence: String,
}

#[derive(Debug)]
pub(super) struct Catalogue {
    labels: Vec<String>,
    rows: Vec<Row>,
    by_name: BTreeMap<(ShapeId, String), RowId>,
    seeds: BTreeMap<Seed, ShapeId>,
    events: BTreeMap<String, u64>,
}

/// The catalogue the scanner ships.
pub(super) static CATALOGUE: LazyLock<Catalogue> = LazyLock::new(|| {
    Catalogue::parse(include_str!("../personal_data_catalogue.yaml"))
        .unwrap_or_else(|error| panic!("personal data catalogue: {error}"))
});

fn evidence_url(evidence: &str, what: &str) -> Result<(), String> {
    if evidence.starts_with("https://developer.atlassian.com/") && evidence.len() > 33 {
        Ok(())
    } else {
        Err(format!(
            "{what} has no evidence URL under https://developer.atlassian.com/ (found {evidence:?})"
        ))
    }
}

impl Catalogue {
    pub(super) fn parse(yaml: &str) -> Result<Self, String> {
        let raw: RawCatalogue = serde_yaml::from_str(yaml).map_err(|error| error.to_string())?;
        if raw.version != 1 {
            return Err(format!("unsupported version {}", raw.version));
        }
        if raw.shapes.len() > MAX_SHAPES {
            return Err(format!("more than {MAX_SHAPES} shapes"));
        }
        let mut ids = BTreeMap::new();
        let mut labels = Vec::new();
        for (index, shape) in raw.shapes.iter().enumerate() {
            if shape.label.trim().is_empty() {
                return Err(format!("shape {} has no label", shape.id));
            }
            if ids
                .insert(shape.id.as_str(), ShapeId(index as u8))
                .is_some()
            {
                return Err(format!("shape {} is defined twice", shape.id));
            }
            labels.push(shape.label.clone());
        }
        let shape = |id: &str, what: &str| {
            ids.get(id)
                .copied()
                .ok_or_else(|| format!("{what} names the unknown shape {id}"))
        };

        let mut seeds = BTreeMap::new();
        for seed in &raw.seeds {
            let what = format!("seed {:?}", seed.selector);
            evidence_url(&seed.evidence, &what)?;
            if seeds
                .insert(seed.selector, shape(&seed.shape, &what)?)
                .is_some()
            {
                return Err(format!("{what} is defined twice"));
            }
        }

        let mut events = BTreeMap::new();
        for group in &raw.events {
            let what = format!("events {:?}", group.names);
            evidence_url(&group.evidence, &what)?;
            let mut shapes = 0;
            for id in &group.shapes {
                shapes |= shape(id, &what)?.bit();
            }
            for name in &group.names {
                if !name.starts_with("avi:") {
                    return Err(format!("event {name} is not an avi: event name"));
                }
                if events.insert(name.clone(), shapes).is_some() {
                    return Err(format!("event {name} is listed twice"));
                }
            }
        }

        let mut rows = Vec::new();
        let mut by_name = BTreeMap::new();
        for row in &raw.rows {
            let what = format!("row {}.{}", row.shape, row.name);
            evidence_url(&row.evidence, &what)?;
            if row.name.is_empty() {
                return Err(format!("{what} has no property name"));
            }
            // A property holds either an object or personal data, never both:
            // a kind on an object-valued path would report a whole object.
            let target = match (&row.child, row.kind) {
                (Some(child), None) => Target::Child(shape(child, &what)?),
                (None, Some(kind)) => Target::Kind(kind.into()),
                _ => return Err(format!("{what} needs exactly one of child and kind")),
            };
            let owner = shape(&row.shape, &what)?;
            let id = RowId::try_from(rows.len()).map_err(|_| "too many rows".to_owned())?;
            if by_name.insert((owner, row.name.clone()), id).is_some() {
                return Err(format!("{what} is defined twice"));
            }
            rows.push(Row {
                shape: owner,
                name: row.name.clone(),
                target,
                app_defined: row.app_defined,
                basis: row.basis,
                evidence: row.evidence.clone(),
            });
        }
        Ok(Self {
            labels,
            rows,
            by_name,
            seeds,
            events,
        })
    }

    /// The row for property `name` of an object of `shape`.
    pub(super) fn row(&self, shape: ShapeId, name: &str) -> Option<(RowId, &Row)> {
        let id = *self.by_name.get(&(shape, name.to_owned()))?;
        Some((id, &self.rows[usize::from(id)]))
    }

    pub(super) fn row_by_id(&self, id: RowId) -> &Row {
        &self.rows[usize::from(id)]
    }

    pub(super) fn seed(&self, seed: Seed) -> Option<ShapeId> {
        self.seeds.get(&seed).copied()
    }

    /// The shapes of the payload of a product event, by its manifest name, as a
    /// bit set. An event the catalogue does not list has none.
    pub(super) fn event_shapes(&self, name: &str) -> u64 {
        self.events.get(name).copied().unwrap_or(0)
    }

    pub(super) fn label(&self, shape: ShapeId) -> &str {
        &self.labels[usize::from(shape.0)]
    }

    /// The row as the proof of a finding quotes it: where the value came from,
    /// the property read, the kind found, and the page that says so.
    pub(super) fn describe(&self, id: RowId) -> String {
        let row = self.row_by_id(id);
        let Target::Kind(kind) = row.target else {
            return format!("{}.{}", self.label(row.shape), row.name);
        };
        format!(
            "{} .{} -> {}{} [{}: {}]",
            self.label(row.shape),
            row.name,
            kind.id(),
            if row.app_defined {
                " (app-defined)"
            } else {
                ""
            },
            row.basis.label(),
            row.evidence
        )
    }

    pub(super) fn kind_of(&self, id: RowId) -> Option<PersonalDataKind> {
        match self.row_by_id(id).target {
            Target::Kind(kind) => Some(kind),
            Target::Child(_) => None,
        }
    }

    /// Every seed, event and row as one sorted line each, for the golden test.
    #[cfg(test)]
    pub(super) fn listing(&self) -> String {
        use std::collections::BTreeSet;
        let mut lines = BTreeSet::new();
        for (seed, shape) in &self.seeds {
            lines.insert(format!("seed {seed:?} -> {}", self.label(*shape)));
        }
        for (name, shapes) in &self.events {
            let labels: Vec<_> = shapes_in(*shapes).map(|shape| self.label(shape)).collect();
            lines.insert(format!("event {name} -> {}", labels.join(" + ")));
        }
        for row in &self.rows {
            let target = match row.target {
                Target::Child(child) => format!("object {}", self.label(child)),
                Target::Kind(kind) => format!("kind {}", kind.id()),
            };
            lines.insert(format!(
                "row {} .{} -> {target}{} [{}]",
                self.label(row.shape),
                row.name,
                if row.app_defined {
                    " (app-defined)"
                } else {
                    ""
                },
                row.basis.label()
            ));
        }
        lines.into_iter().collect::<Vec<_>>().join("\n") + "\n"
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    const MINIMAL: &str = "
version: 1
shapes:
  - { id: a, label: A }
  - { id: b, label: B }
seeds:
  - { selector: function-1, shape: a, evidence: https://developer.atlassian.com/platform/forge/x/ }
events:
  - { names: [avi:jira:created:user], shapes: [a], evidence: https://developer.atlassian.com/platform/forge/x/ }
rows:
  - { shape: a, name: child, child: b, basis: doc, evidence: https://developer.atlassian.com/platform/forge/x/ }
  - { shape: b, name: mail, kind: email, basis: doc, evidence: https://developer.atlassian.com/platform/forge/x/ }
";

    #[test]
    fn the_shipped_catalogue_loads_and_every_line_has_evidence() {
        let catalogue = &*CATALOGUE;
        assert!(!catalogue.rows.is_empty());
        for row in &catalogue.rows {
            assert!(
                row.evidence.starts_with("https://developer.atlassian.com/"),
                "{}.{}",
                catalogue.label(row.shape),
                row.name
            );
        }
        assert!(catalogue.seed(Seed::ResolverCallback0).is_some());
        assert!(catalogue.seed(Seed::Function1).is_some());
        assert!(catalogue.seed(Seed::WebTrigger0).is_some());
        assert_ne!(catalogue.event_shapes("avi:jira:created:user"), 0);
        assert_eq!(catalogue.event_shapes("avi:jira:unknown:thing"), 0);
    }

    #[test]
    fn the_shipped_catalogue_has_no_username_and_no_session_kind() {
        // The kinds are a closed set the parser accepts.
        let yaml = include_str!("../personal_data_catalogue.yaml");
        for forbidden in ["kind: username", "kind: session-id", "kind: session"] {
            assert!(!yaml.contains(forbidden), "{forbidden}");
        }
        for row in &CATALOGUE.rows {
            if let Target::Kind(kind) = row.target {
                assert!(PersonalDataKind::ALL.contains(&kind));
            }
        }
    }

    #[test]
    fn the_shipped_catalogue_matches_its_golden_listing() {
        // A row change shows up here, in review. Regenerate with
        // `FSRT_UPDATE_GOLDEN=1 cargo test -p forge_analyzer shipped_catalogue`.
        let golden = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/src/checkers/personal_data_catalogue.golden.txt"
        );
        let listing = CATALOGUE.listing();
        if std::env::var_os("FSRT_UPDATE_GOLDEN").is_some() {
            std::fs::write(golden, &listing).unwrap();
        }
        assert_eq!(listing, std::fs::read_to_string(golden).unwrap());
    }

    #[test]
    fn a_minimal_catalogue_loads() {
        let catalogue = Catalogue::parse(MINIMAL).unwrap();
        let a = catalogue.seed(Seed::Function1).unwrap();
        let (_, child) = catalogue.row(a, "child").unwrap();
        let Target::Child(b) = child.target else {
            panic!("not a child row")
        };
        let (id, mail) = catalogue.row(b, "mail").unwrap();
        assert_eq!(mail.target, Target::Kind(PersonalDataKind::Email));
        assert_eq!(catalogue.kind_of(id), Some(PersonalDataKind::Email));
        assert!(
            catalogue
                .describe(id)
                .contains("https://developer.atlassian.com/")
        );
        assert!(catalogue.row(b, "other").is_none());
    }

    #[test]
    fn a_row_without_evidence_does_not_load() {
        for broken in [
            MINIMAL.replace(
                "{ shape: b, name: mail, kind: email, basis: doc, evidence: https://developer.atlassian.com/platform/forge/x/ }",
                "{ shape: b, name: mail, kind: email, basis: doc }",
            ),
            MINIMAL.replace(
                "name: mail, kind: email, basis: doc, evidence: https://developer.atlassian.com/platform/forge/x/",
                "name: mail, kind: email, basis: doc, evidence: https://example.com/page",
            ),
            MINIMAL.replace(
                "{ selector: function-1, shape: a, evidence: https://developer.atlassian.com/platform/forge/x/ }",
                "{ selector: function-1, shape: a }",
            ),
            MINIMAL.replace(
                "{ names: [avi:jira:created:user], shapes: [a], evidence: https://developer.atlassian.com/platform/forge/x/ }",
                "{ names: [avi:jira:created:user], shapes: [a], evidence: '' }",
            ),
        ] {
            let error = Catalogue::parse(&broken).unwrap_err();
            assert!(error.contains("evidence URL"), "{error}");
        }
    }

    #[test]
    fn a_property_is_an_object_or_personal_data_never_both_or_neither() {
        let evidence = "basis: doc, evidence: https://developer.atlassian.com/platform/forge/x/";
        for row in [
            format!("{{ shape: a, name: both, child: b, kind: email, {evidence} }}"),
            format!("{{ shape: a, name: neither, {evidence} }}"),
        ] {
            let yaml = MINIMAL.replace("rows:\n", &format!("rows:\n  - {row}\n"));
            let error = Catalogue::parse(&yaml).unwrap_err();
            assert!(error.contains("exactly one of child and kind"), "{error}");
        }
    }

    #[test]
    fn unknown_shapes_kinds_and_duplicates_are_refused() {
        let evidence = "basis: doc, evidence: https://developer.atlassian.com/platform/forge/x/";
        let with_row = |row: String| MINIMAL.replace("rows:\n", &format!("rows:\n  - {row}\n"));
        assert!(
            Catalogue::parse(&with_row(format!(
                "{{ shape: missing, name: x, kind: email, {evidence} }}"
            )))
            .unwrap_err()
            .contains("unknown shape")
        );
        assert!(
            Catalogue::parse(&with_row(format!(
                "{{ shape: a, name: x, kind: username, {evidence} }}"
            )))
            .is_err()
        );
        assert!(
            Catalogue::parse(&with_row(format!(
                "{{ shape: b, name: mail, kind: email, {evidence} }}"
            )))
            .unwrap_err()
            .contains("defined twice")
        );
        assert!(
            Catalogue::parse(&MINIMAL.replace("avi:jira:created:user", "jira:created:user"))
                .unwrap_err()
                .contains("avi:")
        );
    }

    #[test]
    fn shape_sets_round_trip_through_their_bits() {
        let set = ShapeId(0).bit() | ShapeId(5).bit() | ShapeId(63).bit();
        assert_eq!(
            shapes_in(set).collect::<Vec<_>>(),
            [ShapeId(0), ShapeId(5), ShapeId(63)]
        );
        assert_eq!(shapes_in(0).count(), 0);
    }

    #[test]
    fn confluence_user_keys_are_account_ids_not_names_or_emails() {
        let catalogue = &*CATALOGUE;
        let user = catalogue
            .rows
            .iter()
            .find(|row| catalogue.label(row.shape) == "Confluence event user")
            .unwrap()
            .shape;
        for name in [
            "accountId",
            "username",
            "email",
            "publicName",
            "displayName",
        ] {
            let (_, row) = catalogue.row(user, name).unwrap();
            assert_eq!(
                row.target,
                Target::Kind(PersonalDataKind::AccountId),
                "{name}"
            );
        }
    }

    #[test]
    fn app_defined_rows_are_only_the_four_approved_names_and_never_text() {
        let catalogue = &*CATALOGUE;
        let mut names = BTreeSet::new();
        for row in catalogue.rows.iter().filter(|row| row.app_defined) {
            names.insert(row.name.as_str());
            assert!(
                matches!(
                    row.target,
                    Target::Kind(
                        PersonalDataKind::Name
                            | PersonalDataKind::Email
                            | PersonalDataKind::AccountId
                    )
                ),
                "{}",
                row.name
            );
        }
        assert_eq!(
            names,
            BTreeSet::from(["accountId", "displayName", "email", "emailAddress"])
        );
    }
}
