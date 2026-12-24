//! Native Rust Tree-sitter AST indexer for TypeScript/JavaScript, Python, Rust, and Go.
//!
//! Extracts per-file:
//!   - imports / requires (with exact 1-based line numbers)
//!   - exported symbols
//!   - entry-point heuristics (HTTP routes, `main`, CLI commands, exported API handlers)
//!   - symbol references (calls / identifiers)

use crate::fingerprint::is_test_or_fixture_path;
use crate::policy::Policy;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use tree_sitter::{Node, Parser};
use walkdir::WalkDir;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LanguageKind {
    TypeScript,
    Tsx,
    JavaScript,
    Python,
    Rust,
    Go,
}

impl LanguageKind {
    pub fn from_path(path: &Path) -> Option<Self> {
        let ext = path.extension()?.to_str()?.to_ascii_lowercase();
        match ext.as_str() {
            "ts" | "mts" | "cts" => Some(Self::TypeScript),
            "tsx" => Some(Self::Tsx),
            "js" | "mjs" | "cjs" | "jsx" => Some(Self::JavaScript),
            "py" => Some(Self::Python),
            "rs" => Some(Self::Rust),
            "go" => Some(Self::Go),
            _ => None,
        }
    }

    fn ts_language(self) -> tree_sitter::Language {
        match self {
            Self::TypeScript => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
            Self::Tsx => tree_sitter_typescript::LANGUAGE_TSX.into(),
            Self::JavaScript => tree_sitter_javascript::LANGUAGE.into(),
            Self::Python => tree_sitter_python::LANGUAGE.into(),
            Self::Rust => tree_sitter_rust::LANGUAGE.into(),
            Self::Go => tree_sitter_go::LANGUAGE.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportRef {
    pub file_path: String,
    pub line: i32,
    pub specifier: String,
    pub package_name: String,
    pub is_relative: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntryPoint {
    pub file_path: String,
    pub line: i32,
    pub kind: String,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileIndex {
    pub file_path: String,
    pub language: LanguageKind,
    pub is_test: bool,
    pub imports: Vec<ImportRef>,
    pub exports: Vec<String>,
    pub entry_points: Vec<EntryPoint>,
    pub symbol_refs: BTreeSet<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RepoIndex {
    pub files: BTreeMap<String, FileIndex>,
    pub reachable_from_entrypoints: BTreeSet<String>,
}

impl RepoIndex {
    /// Compute production files reachable from any entry point via relative imports.
    pub fn compute_reachability(&mut self) {
        let mut adj: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let all_paths: BTreeSet<String> = self.files.keys().cloned().collect();

        for (rel, fi) in &self.files {
            if fi.is_test {
                continue;
            }
            let targets = adj.entry(rel.clone()).or_default();
            for imp in &fi.imports {
                if !imp.is_relative {
                    continue;
                }
                if let Some(resolved) = resolve_relative_import(rel, &imp.specifier, &all_paths) {
                    targets.push(resolved);
                }
            }
        }

        let mut visited = BTreeSet::new();
        let mut stack: Vec<String> = self
            .files
            .iter()
            .filter(|(_, fi)| !fi.is_test && !fi.entry_points.is_empty())
            .map(|(p, _)| p.clone())
            .collect();

        while let Some(curr) = stack.pop() {
            if !visited.insert(curr.clone()) {
                continue;
            }
            if let Some(neighbors) = adj.get(&curr) {
                for next in neighbors {
                    if !visited.contains(next) {
                        stack.push(next.clone());
                    }
                }
            }
        }

        self.reachable_from_entrypoints = visited;
    }
}

pub fn index_repository(root: &Path, policy: &Policy) -> RepoIndex {
    let mut index = RepoIndex::default();
    for entry in WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_map(|e| e.ok())
    {
        if !entry.file_type().is_file() {
            continue;
        }
        let Some(lang) = LanguageKind::from_path(entry.path()) else {
            continue;
        };
        let rel = entry
            .path()
            .strip_prefix(root)
            .unwrap_or(entry.path())
            .to_string_lossy()
            .replace('\\', "/");
        if policy.is_excluded(&rel) {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if meta.len() > 2 * 1024 * 1024 {
            continue;
        }
        let Ok(source) = std::fs::read_to_string(entry.path()) else {
            continue;
        };
        if let Some(fi) = index_file(&rel, lang, &source) {
            index.files.insert(rel, fi);
        }
    }
    index.compute_reachability();
    index
}

pub fn index_file(rel_path: &str, lang: LanguageKind, source: &str) -> Option<FileIndex> {
    let mut parser = Parser::new();
    parser.set_language(&lang.ts_language()).ok()?;
    let tree = parser.parse(source, None)?;
    let root = tree.root_node();

    let mut fi = FileIndex {
        file_path: rel_path.to_string(),
        language: lang,
        is_test: is_test_or_fixture_path(rel_path),
        imports: Vec::new(),
        exports: Vec::new(),
        entry_points: Vec::new(),
        symbol_refs: BTreeSet::new(),
    };

    // File-name entry-point heuristics (e.g., src/main.rs, app.ts, server.js, route.ts)
    let file_name = Path::new(rel_path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if matches!(
        file_name.as_str(),
        "main.ts"
            | "main.js"
            | "app.ts"
            | "app.js"
            | "server.ts"
            | "server.js"
            | "index.ts"
            | "index.js"
            | "main.py"
            | "app.py"
            | "wsgi.py"
            | "asgi.py"
            | "main.rs"
            | "main.go"
            | "route.ts"
            | "route.js"
    ) && !fi.is_test
    {
        fi.entry_points.push(EntryPoint {
            file_path: rel_path.to_string(),
            line: 1,
            kind: "file_entrypoint".into(),
            name: file_name,
        });
    }

    let bytes = source.as_bytes();
    walk_node(root, bytes, rel_path, lang, &mut fi);
    Some(fi)
}

fn node_text<'a>(node: Node<'_>, bytes: &'a [u8]) -> &'a str {
    node.utf8_text(bytes).unwrap_or("")
}

fn unquote(s: &str) -> String {
    s.trim()
        .trim_matches('"')
        .trim_matches('\'')
        .trim_matches('`')
        .to_string()
}

pub fn normalize_package_name(lang: LanguageKind, raw_spec: &str) -> (String, bool) {
    let spec = unquote(raw_spec);
    match lang {
        LanguageKind::TypeScript | LanguageKind::Tsx | LanguageKind::JavaScript => {
            if spec.starts_with("./") || spec.starts_with("../") || spec == "." || spec == ".." {
                return (spec, true);
            }
            if let Some(rest) = spec.strip_prefix('@') {
                let mut parts = rest.splitn(3, '/');
                let scope = parts.next().unwrap_or("");
                let name = parts.next().unwrap_or("");
                let pkg = if name.is_empty() {
                    format!("@{scope}")
                } else {
                    format!("@{scope}/{name}")
                };
                return (pkg, false);
            }
            let pkg = spec.split('/').next().unwrap_or(&spec).to_string();
            (pkg, false)
        }
        LanguageKind::Python => {
            if spec.starts_with('.') {
                return (spec, true);
            }
            let pkg = spec
                .split('.')
                .next()
                .unwrap_or(&spec)
                .to_ascii_lowercase()
                .replace('_', "-");
            (pkg, false)
        }
        LanguageKind::Rust => {
            if spec.starts_with("crate") || spec.starts_with("self") || spec.starts_with("super") {
                return (spec, true);
            }
            let pkg = spec.split("::").next().unwrap_or(&spec).replace('_', "-");
            (pkg, false)
        }
        LanguageKind::Go => {
            if spec.starts_with("./") || spec.starts_with("../") {
                return (spec, true);
            }
            (spec, false)
        }
    }
}

fn walk_node(node: Node<'_>, bytes: &[u8], rel: &str, lang: LanguageKind, fi: &mut FileIndex) {
    let kind = node.kind();
    let line = (node.start_position().row + 1) as i32;

    match lang {
        LanguageKind::TypeScript | LanguageKind::Tsx | LanguageKind::JavaScript => match kind {
            "import_statement" => {
                if let Some(src) = node.child_by_field_name("source") {
                    let raw = unquote(node_text(src, bytes));
                    let (pkg, is_rel) = normalize_package_name(lang, &raw);
                    if !pkg.is_empty() {
                        fi.imports.push(ImportRef {
                            file_path: rel.into(),
                            line,
                            specifier: raw,
                            package_name: pkg,
                            is_relative: is_rel,
                        });
                    }
                }
            }
            "call_expression" => {
                if let Some(func) = node.child_by_field_name("function") {
                    let fname = node_text(func, bytes).trim();
                    fi.symbol_refs.insert(fname.to_string());
                    if fname == "require" {
                        if let Some(args) = node.child_by_field_name("arguments") {
                            if let Some(first) = args.named_child(0) {
                                if matches!(first.kind(), "string" | "template_string") {
                                    let raw = unquote(node_text(first, bytes));
                                    let (pkg, is_rel) = normalize_package_name(lang, &raw);
                                    if !pkg.is_empty() {
                                        fi.imports.push(ImportRef {
                                            file_path: rel.into(),
                                            line,
                                            specifier: raw,
                                            package_name: pkg,
                                            is_relative: is_rel,
                                        });
                                    }
                                }
                            }
                        }
                    } else if matches!(
                        fname,
                        "app.get"
                            | "app.post"
                            | "app.put"
                            | "app.delete"
                            | "app.patch"
                            | "app.use"
                            | "router.get"
                            | "router.post"
                            | "router.put"
                            | "router.delete"
                            | "router.patch"
                    ) {
                        fi.entry_points.push(EntryPoint {
                            file_path: rel.into(),
                            line,
                            kind: "http_route".into(),
                            name: fname.to_string(),
                        });
                    } else if fname == "command"
                        || fname.ends_with(".command")
                        || fname.ends_with(".addCommand")
                    {
                        fi.entry_points.push(EntryPoint {
                            file_path: rel.into(),
                            line,
                            kind: "cli_command".into(),
                            name: fname.to_string(),
                        });
                    }
                }
            }
            "export_statement" => {
                // Re-export: `export { x } from "./module"` / `export * from "pkg"`.
                if let Some(src) = node.child_by_field_name("source") {
                    let raw = unquote(node_text(src, bytes));
                    let (pkg, is_rel) = normalize_package_name(lang, &raw);
                    if !pkg.is_empty() {
                        fi.imports.push(ImportRef {
                            file_path: rel.into(),
                            line,
                            specifier: raw,
                            package_name: pkg,
                            is_relative: is_rel,
                        });
                    }
                }
                if let Some(decl) = node.child_by_field_name("declaration") {
                    let mut names = Vec::new();
                    if let Some(name_node) = decl.child_by_field_name("name") {
                        names.push(node_text(name_node, bytes).to_string());
                    } else if matches!(decl.kind(), "lexical_declaration" | "variable_declaration")
                    {
                        let mut cursor = decl.walk();
                        for child in decl.named_children(&mut cursor) {
                            if child.kind() == "variable_declarator" {
                                if let Some(name_node) = child.child_by_field_name("name") {
                                    names.push(node_text(name_node, bytes).to_string());
                                }
                            }
                        }
                    }
                    for name in names {
                        if matches!(
                            name.as_str(),
                            "GET" | "POST" | "PUT" | "DELETE" | "PATCH" | "handler" | "main"
                        ) {
                            fi.entry_points.push(EntryPoint {
                                file_path: rel.into(),
                                line,
                                kind: "exported_handler".into(),
                                name: name.clone(),
                            });
                        }
                        fi.exports.push(name);
                    }
                }
            }
            "function_declaration" => {
                if let Some(name_node) = node.child_by_field_name("name") {
                    let name = node_text(name_node, bytes);
                    if name == "main" {
                        fi.entry_points.push(EntryPoint {
                            file_path: rel.into(),
                            line,
                            kind: "main_function".into(),
                            name: "main".into(),
                        });
                    }
                }
            }
            _ => {}
        },
        LanguageKind::Python => match kind {
            "import_statement" => {
                let mut cursor = node.walk();
                for child in node.named_children(&mut cursor) {
                    let raw = if child.kind() == "aliased_import" {
                        child
                            .child_by_field_name("name")
                            .map(|n| node_text(n, bytes))
                            .unwrap_or("")
                    } else {
                        node_text(child, bytes)
                    };
                    if !raw.is_empty() {
                        let (pkg, is_rel) = normalize_package_name(lang, raw);
                        fi.imports.push(ImportRef {
                            file_path: rel.into(),
                            line,
                            specifier: raw.to_string(),
                            package_name: pkg,
                            is_relative: is_rel,
                        });
                    }
                }
            }
            "import_from_statement" => {
                if let Some(module) = node.child_by_field_name("module_name") {
                    let raw = node_text(module, bytes).trim();
                    let (pkg, is_rel) = normalize_package_name(lang, raw);
                    if !pkg.is_empty() {
                        fi.imports.push(ImportRef {
                            file_path: rel.into(),
                            line,
                            specifier: raw.to_string(),
                            package_name: pkg,
                            is_relative: is_rel,
                        });
                    }
                }
            }
            "decorator" => {
                let txt = node_text(node, bytes);
                if txt.contains(".route(")
                    || txt.contains(".get(")
                    || txt.contains(".post(")
                    || txt.contains(".command(")
                {
                    fi.entry_points.push(EntryPoint {
                        file_path: rel.into(),
                        line,
                        kind: "decorator_route".into(),
                        name: txt.lines().next().unwrap_or("").trim().to_string(),
                    });
                }
            }
            "function_definition" => {
                if let Some(name_node) = node.child_by_field_name("name") {
                    let name = node_text(name_node, bytes);
                    if !name.starts_with('_') {
                        fi.exports.push(name.to_string());
                    }
                    if name == "main" {
                        fi.entry_points.push(EntryPoint {
                            file_path: rel.into(),
                            line,
                            kind: "main_function".into(),
                            name: "main".into(),
                        });
                    }
                }
            }
            "call" => {
                if let Some(func) = node.child_by_field_name("function") {
                    fi.symbol_refs
                        .insert(node_text(func, bytes).trim().to_string());
                }
            }
            _ => {}
        },
        LanguageKind::Rust => match kind {
            "use_declaration" => {
                if let Some(arg) = node.child_by_field_name("argument") {
                    let raw = node_text(arg, bytes).trim();
                    let (pkg, is_rel) = normalize_package_name(lang, raw);
                    if !pkg.is_empty() && pkg != "std" && pkg != "core" && pkg != "alloc" {
                        fi.imports.push(ImportRef {
                            file_path: rel.into(),
                            line,
                            specifier: raw.to_string(),
                            package_name: pkg,
                            is_relative: is_rel,
                        });
                    }
                }
            }
            "function_item" => {
                let txt = node_text(node, bytes);
                if let Some(name_node) = node.child_by_field_name("name") {
                    let name = node_text(name_node, bytes);
                    if txt.trim_start().starts_with("pub ") {
                        fi.exports.push(name.to_string());
                    }
                    if name == "main" {
                        fi.entry_points.push(EntryPoint {
                            file_path: rel.into(),
                            line,
                            kind: "main_function".into(),
                            name: "main".into(),
                        });
                    }
                }
            }
            "struct_item" | "enum_item" | "trait_item" => {
                if node_text(node, bytes).trim_start().starts_with("pub ") {
                    if let Some(name_node) = node.child_by_field_name("name") {
                        fi.exports.push(node_text(name_node, bytes).to_string());
                    }
                }
            }
            "call_expression" => {
                if let Some(func) = node.child_by_field_name("function") {
                    let fname = node_text(func, bytes).trim();
                    fi.symbol_refs.insert(fname.to_string());
                    if fname.ends_with(".route") {
                        fi.entry_points.push(EntryPoint {
                            file_path: rel.into(),
                            line,
                            kind: "http_route".into(),
                            name: fname.to_string(),
                        });
                    }
                }
            }
            _ => {}
        },
        LanguageKind::Go => match kind {
            "import_spec" => {
                if let Some(path_node) = node.child_by_field_name("path") {
                    let raw = unquote(node_text(path_node, bytes));
                    let (pkg, is_rel) = normalize_package_name(lang, &raw);
                    if !pkg.is_empty() {
                        fi.imports.push(ImportRef {
                            file_path: rel.into(),
                            line,
                            specifier: raw,
                            package_name: pkg,
                            is_relative: is_rel,
                        });
                    }
                }
            }
            "function_declaration" => {
                if let Some(name_node) = node.child_by_field_name("name") {
                    let name = node_text(name_node, bytes);
                    if name.chars().next().is_some_and(|c| c.is_ascii_uppercase()) {
                        fi.exports.push(name.to_string());
                    }
                    if name == "main" {
                        fi.entry_points.push(EntryPoint {
                            file_path: rel.into(),
                            line,
                            kind: "main_function".into(),
                            name: "main".into(),
                        });
                    }
                }
            }
            "call_expression" => {
                if let Some(func) = node.child_by_field_name("function") {
                    let fname = node_text(func, bytes).trim();
                    fi.symbol_refs.insert(fname.to_string());
                    if fname == "http.HandleFunc" || fname == "http.Handle" {
                        fi.entry_points.push(EntryPoint {
                            file_path: rel.into(),
                            line,
                            kind: "http_route".into(),
                            name: fname.to_string(),
                        });
                    }
                }
            }
            _ => {}
        },
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        walk_node(child, bytes, rel, lang, fi);
    }
}

fn resolve_relative_import(
    from_file: &str,
    spec: &str,
    all_paths: &BTreeSet<String>,
) -> Option<String> {
    let base_dir = Path::new(from_file).parent().unwrap_or(Path::new(""));
    let joined = base_dir.join(spec);
    let mut parts: Vec<String> = Vec::new();
    for comp in joined.components() {
        match comp {
            std::path::Component::Normal(s) => parts.push(s.to_string_lossy().into_owned()),
            std::path::Component::ParentDir => {
                parts.pop();
            }
            _ => {}
        }
    }
    let stem = parts.join("/");
    let candidates = [
        stem.clone(),
        format!("{stem}.ts"),
        format!("{stem}.tsx"),
        format!("{stem}.js"),
        format!("{stem}.jsx"),
        format!("{stem}/index.ts"),
        format!("{stem}/index.js"),
        format!("{stem}.py"),
        format!("{stem}.rs"),
        format!("{stem}.go"),
    ];
    candidates.into_iter().find(|c| all_paths.contains(c))
}
