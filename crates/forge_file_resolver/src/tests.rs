use super::*;

fn resolver_with(modules: &[&str]) -> ForgeResolver {
    let mut file_resolver = ForgeResolver::with_sourceroot("src");
    for module in modules {
        file_resolver.add_module(module);
    }
    file_resolver
}

#[test]
fn relative_directory_import_resolves_to_its_index() {
    let resolver = resolver_with(&["src/index.js", "src/resolvers/index.ts"]);
    assert_eq!(resolver.resolve_import(0, "./resolvers").unwrap(), 1);
    assert_eq!(resolver.resolve_import(0, "./resolvers/").unwrap(), 1);
}

#[test]
fn relative_import_of_a_dotted_file_name_resolves() {
    let resolver = resolver_with(&["src/index.ts", "src/a.service.ts", "src/b.module.js"]);
    assert_eq!(resolver.resolve_import(0, "./a.service").unwrap(), 1);
    assert_eq!(resolver.resolve_import(0, "./b.module").unwrap(), 2);
}

#[test]
fn parent_directory_import_resolves_to_its_index() {
    let resolver = resolver_with(&["src/deep/index.js", "src/shared/index.js"]);
    assert_eq!(resolver.resolve_import(0, "../shared").unwrap(), 1);
}

#[test]
fn file_is_preferred_over_directory_index() {
    let resolver = resolver_with(&["src/index.js", "src/resolvers/index.js", "src/resolvers.js"]);
    assert_eq!(resolver.resolve_import(0, "./resolvers").unwrap(), 2);
}

#[test]
fn bare_specifier_does_not_resolve_to_a_directory_index() {
    let resolver = resolver_with(&["src/index.js", "src/resolvers/index.js"]);
    assert!(resolver.resolve_import(0, "resolvers").is_err());
}

#[test]
fn directory_without_an_index_does_not_resolve() {
    let resolver = resolver_with(&["src/index.js", "src/resolvers/main.js"]);
    assert!(resolver.resolve_import(0, "./resolvers").is_err());
}

#[test]
fn existing_extension_swapping_still_resolves() {
    let resolver = resolver_with(&["src/index.js", "src/util.ts"]);
    assert_eq!(resolver.resolve_import(0, "./util").unwrap(), 1);
    assert_eq!(resolver.resolve_import(0, "./util.js").unwrap(), 1);
}

#[test]
fn test_push() {
    let mut file_resolver = ForgeResolver::with_sourceroot("test/src");
    let id = file_resolver.add_module("index.js");
    assert_eq!(id, 0);
}

#[test]
fn resolves_relative_import_out_of_src_to_sibling_folder() {
    let mut file_resolver = ForgeResolver::with_sourceroot("app/src");
    let index = file_resolver.add_module("app/src/index.js");
    let helper = file_resolver.add_module("app/lib/helper.js");
    let nested = file_resolver.add_module("app/common/util/request-util.ts");

    assert_eq!(
        file_resolver
            .resolve_import(index, "../lib/helper")
            .unwrap(),
        helper
    );
    assert_eq!(
        file_resolver
            .resolve_import(index, "../common/util/request-util.ts")
            .unwrap(),
        nested
    );
    assert_eq!(
        file_resolver
            .resolve_import(helper, "../src/index")
            .unwrap(),
        index
    );
}

#[test]
fn a_module_may_import_itself() {
    let mut file_resolver = ForgeResolver::with_sourceroot("app/src");
    let index = file_resolver.add_module("app/src/index.js");
    let other = file_resolver.add_module("app/src/other.js");

    for specifier in ["./index", "./index.js", "../src/index"] {
        assert_eq!(
            file_resolver.resolve_import(index, specifier).unwrap(),
            index,
            "{specifier}"
        );
    }
    assert_eq!(
        file_resolver.resolve_import(index, "./other").unwrap(),
        other
    );
}

#[test]
fn relative_specifiers_resolve_next_to_the_importer() {
    let mut file_resolver = ForgeResolver::with_sourceroot("app/src");
    let axios = file_resolver.add_module("app/lib/axios.js");
    let sibling = file_resolver.add_module("app/lib/other.js");
    let parent = file_resolver.add_module("app/util.js");

    assert_eq!(
        file_resolver.resolve_import(sibling, "./axios").unwrap(),
        axios
    );
    assert_eq!(
        file_resolver.resolve_import(sibling, "../util").unwrap(),
        parent
    );
    assert_eq!(
        file_resolver.resolve_import(axios, "./other.js").unwrap(),
        sibling
    );
}

/// A bare specifier names a package, never a file next to the importer.
#[test]
fn bare_specifiers_are_not_resolved_next_to_the_importer() {
    let mut file_resolver = ForgeResolver::with_sourceroot("app/src");
    let wrapper = file_resolver.add_module("app/lib/axios.js");
    let sibling = file_resolver.add_module("app/lib/other.js");
    let index = file_resolver.add_module("app/src/index.js");
    let local_axios = file_resolver.add_module("app/src/axios.js");
    file_resolver.add_module("app/src/fs.js");

    // Without a `package.json` nothing says `axios` is a package, so the `baseUrl`-style
    // lookup finds `src/axios.js` (but never `lib/axios.js` next to the importer).
    assert_eq!(
        file_resolver.resolve_import(wrapper, "axios").unwrap(),
        local_axios
    );
    assert_eq!(
        file_resolver.resolve_import(sibling, "axios").unwrap(),
        local_axios
    );

    // `import axios from "axios"` in `lib/axios.js` or a sibling is the package.
    file_resolver.set_declared_packages(["axios".to_owned()]);
    assert!(file_resolver.resolve_import(wrapper, "axios").is_err());
    assert!(file_resolver.resolve_import(sibling, "axios").is_err());
    // so is it in `src/index.js`, although `src/axios.js` exists
    assert!(file_resolver.resolve_import(index, "axios").is_err());
    assert!(file_resolver.resolve_import(index, "axios/lib/x").is_err());
}

#[test]
fn node_builtins_and_scoped_packages_stay_foreign() {
    let mut file_resolver = ForgeResolver::with_sourceroot("app/src");
    let index = file_resolver.add_module("app/src/index.js");
    file_resolver.add_module("app/src/fs.js");
    file_resolver.add_module("app/src/path.js");
    file_resolver.add_module("app/src/@forge/api.js");
    file_resolver.add_module("app/src/fs/promises.js");

    for specifier in [
        "fs",
        "path",
        "node:fs",
        "fs/promises",
        "@forge/api",
        "@forge/resolver",
    ] {
        assert!(
            file_resolver.resolve_import(index, specifier).is_err(),
            "{specifier}"
        );
    }
}

/// TypeScript `baseUrl`-style imports (`utils/db`) are looked up under `src/`, unless the
/// first segment is a package the app declares.
#[test]
fn project_relative_fallback_applies_to_undeclared_bare_specifiers_only() {
    let mut file_resolver = ForgeResolver::with_sourceroot("app/src");
    let deep = file_resolver.add_module("app/src/a/b/deep.ts");
    let db = file_resolver.add_module("app/src/utils/db.ts");
    let lodash = file_resolver.add_module("app/src/lodash/fp.js");

    assert_eq!(file_resolver.resolve_import(deep, "utils/db").unwrap(), db);
    assert_eq!(
        file_resolver.resolve_import(deep, "lodash/fp").unwrap(),
        lodash
    );

    file_resolver.set_declared_packages(["lodash".to_owned()]);
    assert_eq!(file_resolver.resolve_import(deep, "utils/db").unwrap(), db);
    assert!(file_resolver.resolve_import(deep, "lodash/fp").is_err());
    assert!(file_resolver.resolve_import(deep, "lodash").is_err());
}

#[test]
fn absolute_specifiers_resolve_from_the_app_root() {
    let mut file_resolver = ForgeResolver::with_sourceroot("app/src");
    let index = file_resolver.add_module("app/src/a/index.js");
    let lib = file_resolver.add_module("app/lib/helper.js");

    assert_eq!(
        file_resolver.resolve_import(index, "/lib/helper").unwrap(),
        lib
    );
    assert!(file_resolver.resolve_import(index, "/lib/missing").is_err());
}
