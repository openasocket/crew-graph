// SPDX-License-Identifier: AGPL-3.0-only

pub mod boundary;
pub mod c_family;
pub mod csharp;
pub mod dart;
pub mod elixir;
pub mod go_lang;
pub mod java_jvm;
pub mod js_ts;
pub mod lua;
pub mod php;
pub mod python;
pub mod resolve;
pub mod ruby;
pub mod rust_lang;
pub mod sfc;
pub mod shell;
pub mod strip;
pub mod swift;
pub mod zig;

use std::collections::BTreeMap;

use crate::walk::{DiscoveredFile, Language};

pub use resolve::{
    classify_unresolved_import, join_and_normalize_within_root, strip_jsonc, LocalResolver,
    UnresolvedKind,
};
pub use strip::{
    build_line_starts, collect_identifier_references, is_plain_ident, is_string_tok, lex_tokens,
    line_for_offset, strip_comments_and_strings, CommentStyle, StringLit, StrippedSource, Token,
};

/// Category of an extracted module/file dependency statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImportKind {
    /// ESM `import`, `export ... from`, dynamic `import(...)`, CommonJS `require(...)`, or SFC `<script src>`.
    JsModule,
    /// Rust `mod foo;` (with optional `#[path = "..."]`).
    RustMod { custom_path: Option<String> },
    /// Rust `use crate::...`, `use super::...`, `use self::...`.
    RustUse,
    /// Python `import pkg.mod`.
    PythonImport,
    /// Python `from <'.'*level><mod> import sym1, sym2`.
    PythonFrom { level: usize },
    /// Go `import "pkg/path"`.
    GoImport,
    /// File/relative include or module source path (used by C/C++, Ruby, PHP, Dart, Zig, Lua, Shell, Protobuf, Terraform).
    RelativeOrPath,
    /// Symbolic package/namespace import (used by JVM, C#, PHP `use`, Swift, Elixir).
    Namespace,
}

impl ImportKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            ImportKind::JsModule => "js_module",
            ImportKind::RustMod { .. } => "rust_mod",
            ImportKind::RustUse => "rust_use",
            ImportKind::PythonImport => "python_import",
            ImportKind::PythonFrom { .. } => "python_from",
            ImportKind::GoImport => "go_import",
            ImportKind::RelativeOrPath => "relative_or_path",
            ImportKind::Namespace => "namespace",
        }
    }
}

/// A single extracted import/dependency specifier inside a source file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportSpec {
    pub raw: String,
    pub kind: ImportKind,
    pub symbols: Vec<String>,
    pub line: usize,
}

/// Kind of symbol declared in a source file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SymbolKind {
    Function,
    Class,
    Struct,
    Enum,
    Interface,
    Trait,
    Type,
    Const,
    Module,
    Impl,
    Package,
    Service,
    Message,
    Resource,
}

impl SymbolKind {
    pub fn as_str(self) -> &'static str {
        match self {
            SymbolKind::Function => "function",
            SymbolKind::Class => "class",
            SymbolKind::Struct => "struct",
            SymbolKind::Enum => "enum",
            SymbolKind::Interface => "interface",
            SymbolKind::Trait => "trait",
            SymbolKind::Type => "type",
            SymbolKind::Const => "const",
            SymbolKind::Module => "module",
            SymbolKind::Impl => "impl",
            SymbolKind::Package => "package",
            SymbolKind::Service => "service",
            SymbolKind::Message => "message",
            SymbolKind::Resource => "resource",
        }
    }

    pub fn from_id(id: &str) -> Option<SymbolKind> {
        match id {
            "function" => Some(SymbolKind::Function),
            "class" => Some(SymbolKind::Class),
            "struct" => Some(SymbolKind::Struct),
            "enum" => Some(SymbolKind::Enum),
            "interface" => Some(SymbolKind::Interface),
            "trait" => Some(SymbolKind::Trait),
            "type" => Some(SymbolKind::Type),
            "const" => Some(SymbolKind::Const),
            "module" => Some(SymbolKind::Module),
            "impl" => Some(SymbolKind::Impl),
            "package" => Some(SymbolKind::Package),
            "service" => Some(SymbolKind::Service),
            "message" => Some(SymbolKind::Message),
            "resource" => Some(SymbolKind::Resource),
            _ => None,
        }
    }
}

/// A top-level or structural symbol definition inside a source file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SymbolDef {
    pub name: String,
    pub kind: SymbolKind,
    pub line: usize,
    pub exported: bool,
}

/// Uniform output produced by every language scanner.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScannedFile {
    pub imports: Vec<ImportSpec>,
    pub exports: Vec<String>,
    pub definitions: Vec<SymbolDef>,
    pub references: Vec<String>,
}

/// Dispatch `src` to the appropriate language scanner for `language`.
pub fn scan_source(language: Language, src: &str) -> ScannedFile {
    match language {
        Language::JavaScript | Language::TypeScript => js_ts::scan_js_ts(src),
        Language::Vue | Language::Svelte => sfc::scan_vue_or_svelte(src),
        Language::Astro => sfc::scan_astro(src),
        Language::Rust => rust_lang::scan_rust(src),
        Language::Python => python::scan_python(src),
        Language::Go => go_lang::scan_go(src),
        Language::Java | Language::Kotlin | Language::Scala => java_jvm::scan_jvm(src, language),
        Language::C | Language::Cpp | Language::ObjC => c_family::scan_c_family(src),
        Language::CSharp => csharp::scan_csharp(src),
        Language::Ruby => ruby::scan_ruby(src),
        Language::Php => php::scan_php(src),
        Language::Swift => swift::scan_swift(src),
        Language::Dart => dart::scan_dart(src),
        Language::Elixir => elixir::scan_elixir(src),
        Language::Zig => zig::scan_zig(src),
        Language::Lua => lua::scan_lua(src),
        Language::Shell => shell::scan_shell(src),
        Language::Protobuf => boundary::scan_protobuf(src),
        Language::Terraform => boundary::scan_terraform(src),
    }
}

/// Compute deterministic sorted per-language node counts (`language_id -> file_count`) for graph stats.
pub fn count_nodes_by_language(files: &[DiscoveredFile]) -> BTreeMap<String, usize> {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for file in files {
        *counts
            .entry(file.language.as_str().to_string())
            .or_insert(0) += 1;
    }
    counts
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn js_ts_scanner_ignores_comments_strings_regex_and_extracts_real_edges() {
        let code = r#"
// import fake1 from './fake1.js';
/*
  require('./fake2.js');
  import('./fake3.js');
*/
const literal = "import fake4 from './fake4.js'; require('./fake5.js')";
const quoteRegex = /["']/;
import defExport, { alpha, beta as b, type MyType } from './utils';
const cjsMod = require('./legacy.cjs');
const tpl = `ignore import('./fake6.js') but keep ${import('./dynamic.mjs')}`;
export { pubFn } from './reexport.ts';
export async function runPipeline(input: MyType) {
    return alpha(cjsMod, input);
}
export class EngineCore {}
export interface GraphNode { id: string; }
export type NodeId = string;
"#;

        let scanned = scan_source(Language::TypeScript, code);
        let raw_imports: Vec<&str> = scanned.imports.iter().map(|i| i.raw.as_str()).collect();
        assert_eq!(
            raw_imports,
            vec![
                "./utils",
                "./legacy.cjs",
                "./dynamic.mjs",
                "./reexport.ts"
            ]
        );
        assert!(scanned.exports.contains(&"runPipeline".to_string()));
        assert!(scanned.exports.contains(&"EngineCore".to_string()));
        assert!(scanned.exports.contains(&"GraphNode".to_string()));
        assert!(scanned.exports.contains(&"NodeId".to_string()));
        assert!(scanned.exports.contains(&"pubFn".to_string()));
        assert!(scanned.references.contains(&"alpha".to_string()));
        assert!(!scanned.references.contains(&"fake4".to_string()));
    }

    #[test]
    fn vue_svelte_and_astro_extract_scripts_and_frontmatter() {
        let vue_src = r#"
<template>
  <div>Don't break on apostrophe</div>
</template>
<!-- <script>import './commented-out.js'</script> -->
<script lang="ts">
export interface Props { title: string; }
</script>
<script setup lang="ts">
import Card from './components/Card.vue';
const count = 0;
</script>
"#;
        let vue_scanned = scan_source(Language::Vue, vue_src);
        let vue_imps: Vec<&str> = vue_scanned.imports.iter().map(|i| i.raw.as_str()).collect();
        assert_eq!(vue_imps, vec!["./components/Card.vue"]);
        assert!(vue_scanned.definitions.iter().any(|d| d.name == "Props"));
        assert!(vue_scanned.definitions.iter().any(|d| d.name == "count"));

        let astro_src = r#"---
import Layout from '../layouts/Base.astro';
import { formatTitle } from '../lib/text';
export const prerender = true;
---
<Layout title={formatTitle("Home")}>
  <script>
    import '../scripts/client';
  </script>
</Layout>
"#;
        let astro_scanned = scan_source(Language::Astro, astro_src);
        let astro_imps: Vec<&str> = astro_scanned.imports.iter().map(|i| i.raw.as_str()).collect();
        assert_eq!(
            astro_imps,
            vec!["../layouts/Base.astro", "../lib/text", "../scripts/client"]
        );
        assert!(astro_scanned.exports.contains(&"prerender".to_string()));
    }

    #[test]
    fn rust_scanner_handles_lifetimes_nested_comments_raw_strings_and_use_trees() {
        let rs_src = r##"
/* outer /* nested use crate::fake_nested::Nope; */ still comment */
// mod fake_line_comment;
pub mod sub;
mod internal_inline {
    pub fn helper() {}
}
use crate::{walk::{WalkResult, self}, lang::strip as st};
use super::sibling::Runner;
use self::sub::Child;

pub struct Graph<'a> {
    label: &'a str,
}

impl<'a> Graph<'a> {
    pub fn label(&self) -> &'a str {
        let raw = r#"use crate::fake_raw::NoWay;"#;
        let _ = raw;
        Runner::exec(self.label)
    }
}
"##;
        let scanned = scan_source(Language::Rust, rs_src);
        let raw_imports: Vec<&str> = scanned.imports.iter().map(|i| i.raw.as_str()).collect();
        assert_eq!(
            raw_imports,
            vec![
                "sub",
                "crate::walk::WalkResult",
                "crate::walk",
                "crate::lang::strip",
                "super::sibling::Runner",
                "self::sub::Child",
            ]
        );
        assert!(scanned
            .definitions
            .iter()
            .any(|d| d.name == "Graph" && d.kind == SymbolKind::Struct && d.exported));
        assert!(scanned
            .definitions
            .iter()
            .any(|d| d.name == "Graph" && d.kind == SymbolKind::Impl));
        assert!(scanned
            .definitions
            .iter()
            .any(|d| d.name == "internal_inline" && d.kind == SymbolKind::Module));
        assert!(scanned.references.contains(&"Runner".to_string()));
        assert!(!scanned.references.contains(&"fake_raw".to_string()));
    }

    #[test]
    fn python_scanner_handles_docstrings_multiline_from_and_async_defs() {
        let py_src = r#"
"""
from .fake_doc import nope
import fake_doc_mod
"""
# import fake_comment
import core.config as cfg
from . import local_mod
from ..shared.db import (
    connect,
    disconnect as close_db,
)

class Repository:
    def query(self):
        return connect()

async def fetch_items():
    return Repository().query()

def _private_helper():
    pass
"#;
        let scanned = scan_source(Language::Python, py_src);
        assert_eq!(scanned.imports.len(), 3);
        assert_eq!(scanned.imports[0].raw, "core.config");
        assert_eq!(
            scanned.imports[1],
            ImportSpec {
                raw: String::new(),
                kind: ImportKind::PythonFrom { level: 1 },
                symbols: vec!["local_mod".to_string()],
                line: 8,
            }
        );
        assert_eq!(scanned.imports[2].raw, "shared.db");
        assert_eq!(
            scanned.imports[2].kind,
            ImportKind::PythonFrom { level: 2 }
        );
        assert_eq!(scanned.imports[2].symbols, vec!["connect", "disconnect"]);
        assert_eq!(scanned.exports, vec!["Repository", "fetch_items"]);
    }

    #[test]
    fn go_scanner_handles_grouped_imports_packages_and_types() {
        let go_src = r#"
package service

// import "example.com/demo/fake_comment"
import "context"
import (
    "fmt"
    auth "example.com/demo/internal/auth"
    _ "example.com/demo/internal/migrations"
)

const rawNote = `import "example.com/demo/fake_raw"`

type (
    Store interface {
        Load(ctx context.Context) error
    }
    Engine struct{}
)

func (e *Engine) Start() string {
    return fmt.Sprint(auth.Check(), rawNote)
}
"#;
        let scanned = scan_source(Language::Go, go_src);
        let imps: Vec<&str> = scanned.imports.iter().map(|i| i.raw.as_str()).collect();
        assert_eq!(
            imps,
            vec![
                "context",
                "fmt",
                "example.com/demo/internal/auth",
                "example.com/demo/internal/migrations",
            ]
        );
        assert!(scanned
            .definitions
            .iter()
            .any(|d| d.name == "service" && d.kind == SymbolKind::Package));
        assert!(scanned
            .definitions
            .iter()
            .any(|d| d.name == "Store" && d.kind == SymbolKind::Interface && d.exported));
        assert!(scanned
            .definitions
            .iter()
            .any(|d| d.name == "Engine" && d.kind == SymbolKind::Struct && d.exported));
        assert!(scanned
            .definitions
            .iter()
            .any(|d| d.name == "Start" && d.kind == SymbolKind::Function && d.exported));
    }

    #[test]
    fn local_resolver_resolves_js_rust_python_and_go_deterministically() {
        let resolver = LocalResolver::from_paths([
            // JS/TS + SFC
            "src/index.ts",
            "src/utils/math.ts",
            "src/components/index.tsx",
            "src/components/Card.vue",
            // Rust
            "crates/core/src/lib.rs",
            "crates/core/src/walk.rs",
            "crates/core/src/lang/mod.rs",
            "crates/core/src/lang/js_ts.rs",
            "crates/core/src/lang/strip.rs",
            // Python
            "pkg/__init__.py",
            "pkg/api/routes.py",
            "pkg/api/deps.py",
            "pkg/shared/__init__.py",
            "pkg/shared/db.py",
            // Go
            "cmd/server/main.go",
            "internal/auth/token.go",
            "internal/auth/verify.go",
            "internal/auth/token_test.go",
        ])
        .with_go_module("example.com/demo");

        // JS/TS extension probing, TS `.js` -> `.ts` ESM mapping, `index.tsx`, `@/` alias
        assert_eq!(
            resolver.resolve_import(
                "src/index.ts",
                Language::TypeScript,
                &ImportSpec {
                    raw: "./utils/math.js".to_string(),
                    kind: ImportKind::JsModule,
                    symbols: vec![],
                    line: 1,
                }
            ),
            vec!["src/utils/math.ts"]
        );
        assert_eq!(
            resolver.resolve_import(
                "src/index.ts",
                Language::TypeScript,
                &ImportSpec {
                    raw: "./components".to_string(),
                    kind: ImportKind::JsModule,
                    symbols: vec![],
                    line: 2,
                }
            ),
            vec!["src/components/index.tsx"]
        );
        assert_eq!(
            resolver.resolve_import(
                "src/components/index.tsx",
                Language::TypeScript,
                &ImportSpec {
                    raw: "@/components/Card.vue".to_string(),
                    kind: ImportKind::JsModule,
                    symbols: vec![],
                    line: 3,
                }
            ),
            vec!["src/components/Card.vue"]
        );

        // Rust `mod lang;`, `use crate::...`, `use super::...` from both `js_ts.rs` and `mod.rs`
        assert_eq!(
            resolver.resolve_import(
                "crates/core/src/lib.rs",
                Language::Rust,
                &ImportSpec {
                    raw: "lang".to_string(),
                    kind: ImportKind::RustMod { custom_path: None },
                    symbols: vec![],
                    line: 1,
                }
            ),
            vec!["crates/core/src/lang/mod.rs"]
        );
        assert_eq!(
            resolver.resolve_import(
                "crates/core/src/lang/js_ts.rs",
                Language::Rust,
                &ImportSpec {
                    raw: "super::strip::CommentStyle".to_string(),
                    kind: ImportKind::RustUse,
                    symbols: vec![],
                    line: 2,
                }
            ),
            vec!["crates/core/src/lang/strip.rs"]
        );
        assert_eq!(
            resolver.resolve_import(
                "crates/core/src/lang/mod.rs",
                Language::Rust,
                &ImportSpec {
                    raw: "super::walk::Language".to_string(),
                    kind: ImportKind::RustUse,
                    symbols: vec![],
                    line: 3,
                }
            ),
            vec!["crates/core/src/walk.rs"]
        );

        // Python relative `from . import deps` and `from ..shared import db`
        assert_eq!(
            resolver.resolve_import(
                "pkg/api/routes.py",
                Language::Python,
                &ImportSpec {
                    raw: String::new(),
                    kind: ImportKind::PythonFrom { level: 1 },
                    symbols: vec!["deps".to_string()],
                    line: 1,
                }
            ),
            vec!["pkg/api/deps.py"]
        );
        assert_eq!(
            resolver.resolve_import(
                "pkg/api/routes.py",
                Language::Python,
                &ImportSpec {
                    raw: "shared".to_string(),
                    kind: ImportKind::PythonFrom { level: 2 },
                    symbols: vec!["db".to_string()],
                    line: 2,
                }
            ),
            vec![
                "pkg/shared/__init__.py",
                "pkg/shared/db.py"
            ]
        );

        // Go package dir mapping (non-test `.go` files only, stdlib ignored)
        assert_eq!(
            resolver.resolve_import(
                "cmd/server/main.go",
                Language::Go,
                &ImportSpec {
                    raw: "example.com/demo/internal/auth".to_string(),
                    kind: ImportKind::GoImport,
                    symbols: vec![],
                    line: 1,
                }
            ),
            vec!["internal/auth/token.go", "internal/auth/verify.go"]
        );
        assert!(resolver
            .resolve_import(
                "cmd/server/main.go",
                Language::Go,
                &ImportSpec {
                    raw: "net/http".to_string(),
                    kind: ImportKind::GoImport,
                    symbols: vec![],
                    line: 2,
                }
            )
            .is_empty());

        // Path traversal escaping project root must never resolve
        assert!(resolver
            .resolve_import(
                "src/index.ts",
                Language::TypeScript,
                &ImportSpec {
                    raw: "../../../outside.ts".to_string(),
                    kind: ImportKind::JsModule,
                    symbols: vec![],
                    line: 3,
                }
            )
            .is_empty());
    }

    #[test]
    fn svelte_and_commonjs_module_exports_extract_cleanly() {
        let svelte_src = r#"
<script context="module" lang="ts">
  export const MODULE_ID = "widget";
</script>
<script lang="ts">
  import { formatVal } from './format';
  export let value = 0;
</script>
<button>{formatVal(value)}</button>
"#;
        let sv = scan_source(Language::Svelte, svelte_src);
        assert_eq!(sv.imports.len(), 1);
        assert_eq!(sv.imports[0].raw, "./format");
        assert!(sv.exports.contains(&"MODULE_ID".to_string()));
        assert!(sv.exports.contains(&"value".to_string()));

        let cjs_src = r#"
const fsSafe = require('../lib/fs-safe');
const pkg = require('node:path');
function buildGraph(root) { return fsSafe.check(root, pkg); }
module.exports = { buildGraph };
"#;
        let cjs = scan_source(Language::JavaScript, cjs_src);
        let imps: Vec<&str> = cjs.imports.iter().map(|i| i.raw.as_str()).collect();
        assert_eq!(imps, vec!["../lib/fs-safe", "node:path"]);
        assert!(cjs.exports.contains(&"buildGraph".to_string()));
        assert!(cjs
            .definitions
            .iter()
            .any(|d| d.name == "buildGraph" && d.kind == SymbolKind::Function));
    }

    #[test]
    fn jvm_c_family_csharp_ruby_php_swift_scanners_extract_real_edges_and_defs() {
        // Java / Kotlin / Scala
        let java_src = r#"
package com.example.core;
// import com.example.FakeComment;
import com.example.util.Helper;
import static com.example.math.Calc.*;
public class Engine {
    private String note = "import com.example.FakeString;";
}
public interface Runner {}
"#;
        let java = scan_source(Language::Java, java_src);
        let java_imps: Vec<&str> = java.imports.iter().map(|i| i.raw.as_str()).collect();
        assert_eq!(java_imps, vec!["com.example.util.Helper", "com.example.math.Calc.*"]);
        assert!(java.definitions.iter().any(|d| d.name == "com.example.core" && d.kind == SymbolKind::Package));
        assert!(java.definitions.iter().any(|d| d.name == "Engine" && d.kind == SymbolKind::Class && d.exported));
        assert!(java.definitions.iter().any(|d| d.name == "Runner" && d.kind == SymbolKind::Interface));

        let kt_src = r#"
package com.example.app
import com.example.core.Engine
object AppRegistry
fun runApp(): Unit {}
"#;
        let kt = scan_source(Language::Kotlin, kt_src);
        assert_eq!(kt.imports.iter().map(|i| i.raw.as_str()).collect::<Vec<_>>(), vec!["com.example.core.Engine"]);
        assert!(kt.definitions.iter().any(|d| d.name == "AppRegistry" && d.kind == SymbolKind::Module));
        assert!(kt.definitions.iter().any(|d| d.name == "runApp" && d.kind == SymbolKind::Function));

        let scala_src = r#"
package com.example.svc
import com.example.core.{Engine, Runner => R}
trait Service
def handle(): Unit = ()
"#;
        let scala = scan_source(Language::Scala, scala_src);
        assert_eq!(
            scala.imports.iter().map(|i| i.raw.as_str()).collect::<Vec<_>>(),
            vec!["com.example.core.Engine", "com.example.core.Runner"]
        );
        assert!(scala.definitions.iter().any(|d| d.name == "Service" && d.kind == SymbolKind::Trait));
        assert!(scala.definitions.iter().any(|d| d.name == "handle" && d.kind == SymbolKind::Function));

        // C / C++ / Objective-C
        let cpp_src = r#"
// #include "fake_comment.h"
#include <stdio.h>
#include "engine/graph.hpp"
#import "bridge.h"
struct Node { int id; };
class GraphIndex {};
int compute_score(int x) { return x; }
@interface BridgeView
@end
"#;
        let cpp = scan_source(Language::Cpp, cpp_src);
        assert_eq!(
            cpp.imports.iter().map(|i| i.raw.as_str()).collect::<Vec<_>>(),
            vec!["engine/graph.hpp", "bridge.h"]
        );
        assert!(cpp.definitions.iter().any(|d| d.name == "Node" && d.kind == SymbolKind::Struct));
        assert!(cpp.definitions.iter().any(|d| d.name == "GraphIndex" && d.kind == SymbolKind::Class));
        assert!(cpp.definitions.iter().any(|d| d.name == "compute_score" && d.kind == SymbolKind::Function));
        assert!(cpp.definitions.iter().any(|d| d.name == "BridgeView" && d.kind == SymbolKind::Class));

        // C#
        let cs_src = r#"
using MyApp.Services;
namespace MyApp.Api;
public record OrderDto(int Id);
public interface IOrderRepo {}
public struct Metric {}
public class OrderController {
    void Run() { using (var s = Open()) {} }
}
"#;
        let cs = scan_source(Language::CSharp, cs_src);
        assert_eq!(cs.imports.iter().map(|i| i.raw.as_str()).collect::<Vec<_>>(), vec!["MyApp.Services"]);
        assert!(cs.definitions.iter().any(|d| d.name == "MyApp.Api" && d.kind == SymbolKind::Package));
        assert!(cs.definitions.iter().any(|d| d.name == "OrderDto" && d.kind == SymbolKind::Class));
        assert!(cs.definitions.iter().any(|d| d.name == "IOrderRepo" && d.kind == SymbolKind::Interface));
        assert!(cs.definitions.iter().any(|d| d.name == "Metric" && d.kind == SymbolKind::Struct));

        // Ruby
        let rb_src = r#"
# require_relative 'fake'
require_relative 'utils/helper'
require 'core/engine'
module Billing
  class Invoice
    def calculate_total
    end
  end
end
"#;
        let rb = scan_source(Language::Ruby, rb_src);
        assert_eq!(
            rb.imports.iter().map(|i| i.raw.as_str()).collect::<Vec<_>>(),
            vec!["./utils/helper", "core/engine"]
        );
        assert!(rb.definitions.iter().any(|d| d.name == "Billing" && d.kind == SymbolKind::Module));
        assert!(rb.definitions.iter().any(|d| d.name == "Invoice" && d.kind == SymbolKind::Class));
        assert!(rb.definitions.iter().any(|d| d.name == "calculate_total" && d.kind == SymbolKind::Function));

        // PHP
        let php_src = r#"<?php
namespace App\Http;
use App\Services\{Auth, Mailer};
require_once __DIR__ . '/bootstrap.php';
interface Guard {}
trait Auditable {}
class LoginController {
    public function handle() {}
}
"#;
        let php = scan_source(Language::Php, php_src);
        assert_eq!(
            php.imports.iter().map(|i| i.raw.as_str()).collect::<Vec<_>>(),
            vec!["App\\Services\\Auth", "App\\Services\\Mailer", "./bootstrap.php"]
        );
        assert!(php.definitions.iter().any(|d| d.name == "App\\Http" && d.kind == SymbolKind::Package));
        assert!(php.definitions.iter().any(|d| d.name == "Guard" && d.kind == SymbolKind::Interface));
        assert!(php.definitions.iter().any(|d| d.name == "Auditable" && d.kind == SymbolKind::Trait));
        assert!(php.definitions.iter().any(|d| d.name == "LoginController" && d.kind == SymbolKind::Class));
        assert!(php.definitions.iter().any(|d| d.name == "handle" && d.kind == SymbolKind::Function));

        // Swift
        let swift_src = r#"
import Foundation
import CoreKit
public protocol Store {}
public struct Item {}
public enum Status { case ok }
public class Manager {
    public func sync() {}
}
"#;
        let swift = scan_source(Language::Swift, swift_src);
        assert_eq!(
            swift.imports.iter().map(|i| i.raw.as_str()).collect::<Vec<_>>(),
            vec!["Foundation", "CoreKit"]
        );
        assert!(swift.definitions.iter().any(|d| d.name == "Store" && d.kind == SymbolKind::Interface));
        assert!(swift.definitions.iter().any(|d| d.name == "Item" && d.kind == SymbolKind::Struct));
        assert!(swift.definitions.iter().any(|d| d.name == "Status" && d.kind == SymbolKind::Enum));
        assert!(swift.definitions.iter().any(|d| d.name == "Manager" && d.kind == SymbolKind::Class));
        assert!(swift.definitions.iter().any(|d| d.name == "sync" && d.kind == SymbolKind::Function));
    }

    #[test]
    fn dart_elixir_zig_lua_shell_and_boundary_scanners_extract_real_edges_and_defs() {
        // Dart
        let dart_src = r#"
import 'package:my_app/models/user.dart';
export 'widgets/card.dart';
part 'screen.g.dart';
class HomeScreen {}
mixin LoggerMixin {}
extension StringExt on String {}
"#;
        let dart = scan_source(Language::Dart, dart_src);
        assert_eq!(
            dart.imports.iter().map(|i| i.raw.as_str()).collect::<Vec<_>>(),
            vec!["package:my_app/models/user.dart", "widgets/card.dart", "screen.g.dart"]
        );
        assert!(dart.definitions.iter().any(|d| d.name == "HomeScreen" && d.kind == SymbolKind::Class));
        assert!(dart.definitions.iter().any(|d| d.name == "LoggerMixin" && d.kind == SymbolKind::Trait));
        assert!(dart.definitions.iter().any(|d| d.name == "StringExt" && d.kind == SymbolKind::Impl));

        // Elixir
        let ex_src = r#"
defmodule MyApp.Accounts do
  @doc """
  alias MyApp.FakeDoc
  """
  alias MyApp.{Repo, User}
  import Ecto.Query
  use GenServer
  require Logger
  def fetch_user(id), do: Repo.get(User, id)
  defp helper(x), do: x
end
"#;
        let ex = scan_source(Language::Elixir, ex_src);
        assert_eq!(
            ex.imports.iter().map(|i| i.raw.as_str()).collect::<Vec<_>>(),
            vec!["MyApp.Repo", "MyApp.User", "Ecto.Query", "GenServer", "Logger"]
        );
        assert!(ex.definitions.iter().any(|d| d.name == "MyApp.Accounts" && d.kind == SymbolKind::Module));
        assert!(ex.definitions.iter().any(|d| d.name == "fetch_user" && d.kind == SymbolKind::Function && d.exported));
        assert!(ex.definitions.iter().any(|d| d.name == "helper" && d.kind == SymbolKind::Function && !d.exported));

        // Zig
        let zig_src = r#"
const std = @import("std");
const util = @import("./util.zig");
pub const Mode = enum { fast, safe };
pub const Graph = struct { count: usize };
pub fn build() void {}
"#;
        let zig = scan_source(Language::Zig, zig_src);
        assert_eq!(zig.imports.iter().map(|i| i.raw.as_str()).collect::<Vec<_>>(), vec!["std", "./util.zig"]);
        assert!(zig.definitions.iter().any(|d| d.name == "Mode" && d.kind == SymbolKind::Enum && d.exported));
        assert!(zig.definitions.iter().any(|d| d.name == "Graph" && d.kind == SymbolKind::Struct && d.exported));
        assert!(zig.definitions.iter().any(|d| d.name == "build" && d.kind == SymbolKind::Function && d.exported));

        // Lua
        let lua_src = r#"
--[[
  require("fake.block")
]]
-- dofile("fake_line.lua")
local cfg = require("app.config")
dofile("scripts/init.lua")
local function secret() end
function M.start() return cfg end
"#;
        let lua = scan_source(Language::Lua, lua_src);
        assert_eq!(
            lua.imports.iter().map(|i| i.raw.as_str()).collect::<Vec<_>>(),
            vec!["app.config", "scripts/init.lua"]
        );
        assert!(lua.definitions.iter().any(|d| d.name == "secret" && !d.exported));
        assert!(lua.definitions.iter().any(|d| d.name == "M.start" && d.exported));

        // Shell
        let sh_src = r#"#!/usr/bin/env bash
# source ./fake.sh
source "${SCRIPT_DIR}/lib/common.sh"
. ./env.sh
function deploy_app() {
  echo "ok"
}
cleanup_tmp() {
  echo "done"
}
"#;
        let sh = scan_source(Language::Shell, sh_src);
        assert_eq!(
            sh.imports.iter().map(|i| i.raw.as_str()).collect::<Vec<_>>(),
            vec!["./lib/common.sh", "./env.sh"]
        );
        assert!(sh.definitions.iter().any(|d| d.name == "deploy_app" && d.kind == SymbolKind::Function));
        assert!(sh.definitions.iter().any(|d| d.name == "cleanup_tmp" && d.kind == SymbolKind::Function));

        // Protobuf
        let proto_src = r#"
syntax = "proto3";
package api.v1;
import "common/types.proto";
message UserRequest { string id = 1; }
service UserService {
  rpc GetUser(UserRequest) returns (UserRequest);
}
"#;
        let proto = scan_source(Language::Protobuf, proto_src);
        assert_eq!(proto.imports.iter().map(|i| i.raw.as_str()).collect::<Vec<_>>(), vec!["common/types.proto"]);
        assert!(proto.definitions.iter().any(|d| d.name == "UserRequest" && d.kind == SymbolKind::Message));
        assert!(proto.definitions.iter().any(|d| d.name == "UserService" && d.kind == SymbolKind::Service));
        assert!(proto.definitions.iter().any(|d| d.name == "GetUser" && d.kind == SymbolKind::Function));

        // Terraform
        let tf_src = r#"
# module "fake" { source = "./fake" }
module "vpc" {
  source = "./modules/vpc"
}
resource "aws_s3_bucket" "logs" {}
data "aws_caller_identity" "current" {}
output "vpc_id" { value = module.vpc.id }
"#;
        let tf = scan_source(Language::Terraform, tf_src);
        assert_eq!(tf.imports.iter().map(|i| i.raw.as_str()).collect::<Vec<_>>(), vec!["./modules/vpc"]);
        assert!(tf.definitions.iter().any(|d| d.name == "vpc" && d.kind == SymbolKind::Module));
        assert!(tf.definitions.iter().any(|d| d.name == "aws_s3_bucket.logs" && d.kind == SymbolKind::Resource));
        assert!(tf.definitions.iter().any(|d| d.name == "data.aws_caller_identity.current" && d.kind == SymbolKind::Resource));
        assert!(tf.exports.contains(&"vpc_id".to_string()));
    }

    #[test]
    fn tier2_local_resolver_and_language_counts_are_deterministic() {
        let resolver = LocalResolver::from_paths([
            "src/main/java/com/example/core/Engine.java",
            "src/main/java/com/example/app/App.java",
            "include/engine/graph.hpp",
            "src/main.cpp",
            "app/runner.rb",
            "app/utils/helper.rb",
            "src/Services/Auth.php",
            "src/Http/Login.php",
            "lib/main.dart",
            "lib/models/user.dart",
            "lib/my_app/accounts/user.ex",
            "lib/my_app/web.ex",
            "src/main.zig",
            "src/util.zig",
            "lua/app/config.lua",
            "scripts/deploy.sh",
            "scripts/lib/common.sh",
            "proto/common/types.proto",
            "proto/api/user.proto",
            "infra/main.tf",
            "infra/modules/vpc/main.tf",
            "infra/modules/vpc/outputs.tf",
        ]);

        assert_eq!(
            resolver.resolve_import(
                "src/main/java/com/example/app/App.java",
                Language::Java,
                &ImportSpec {
                    raw: "com.example.core.Engine".to_string(),
                    kind: ImportKind::Namespace,
                    symbols: vec![],
                    line: 1,
                }
            ),
            vec!["src/main/java/com/example/core/Engine.java"]
        );
        assert_eq!(
            resolver.resolve_import(
                "src/main.cpp",
                Language::Cpp,
                &ImportSpec {
                    raw: "engine/graph.hpp".to_string(),
                    kind: ImportKind::RelativeOrPath,
                    symbols: vec![],
                    line: 1,
                }
            ),
            vec!["include/engine/graph.hpp"]
        );
        assert_eq!(
            resolver.resolve_import(
                "app/runner.rb",
                Language::Ruby,
                &ImportSpec {
                    raw: "./utils/helper".to_string(),
                    kind: ImportKind::RelativeOrPath,
                    symbols: vec![],
                    line: 1,
                }
            ),
            vec!["app/utils/helper.rb"]
        );
        assert_eq!(
            resolver.resolve_import(
                "src/Http/Login.php",
                Language::Php,
                &ImportSpec {
                    raw: "App\\Services\\Auth".to_string(),
                    kind: ImportKind::Namespace,
                    symbols: vec![],
                    line: 1,
                }
            ),
            vec!["src/Services/Auth.php"]
        );
        assert_eq!(
            resolver.resolve_import(
                "lib/main.dart",
                Language::Dart,
                &ImportSpec {
                    raw: "package:my_app/models/user.dart".to_string(),
                    kind: ImportKind::RelativeOrPath,
                    symbols: vec![],
                    line: 1,
                }
            ),
            vec!["lib/models/user.dart"]
        );
        assert_eq!(
            resolver.resolve_import(
                "lib/my_app/web.ex",
                Language::Elixir,
                &ImportSpec {
                    raw: "MyApp.Accounts.User".to_string(),
                    kind: ImportKind::Namespace,
                    symbols: vec![],
                    line: 1,
                }
            ),
            vec!["lib/my_app/accounts/user.ex"]
        );
        assert_eq!(
            resolver.resolve_import(
                "src/main.zig",
                Language::Zig,
                &ImportSpec {
                    raw: "./util.zig".to_string(),
                    kind: ImportKind::RelativeOrPath,
                    symbols: vec![],
                    line: 1,
                }
            ),
            vec!["src/util.zig"]
        );
        assert_eq!(
            resolver.resolve_import(
                "lua/app/init.lua",
                Language::Lua,
                &ImportSpec {
                    raw: "app.config".to_string(),
                    kind: ImportKind::RelativeOrPath,
                    symbols: vec![],
                    line: 1,
                }
            ),
            vec!["lua/app/config.lua"]
        );
        assert_eq!(
            resolver.resolve_import(
                "scripts/deploy.sh",
                Language::Shell,
                &ImportSpec {
                    raw: "./lib/common.sh".to_string(),
                    kind: ImportKind::RelativeOrPath,
                    symbols: vec![],
                    line: 1,
                }
            ),
            vec!["scripts/lib/common.sh"]
        );
        assert_eq!(
            resolver.resolve_import(
                "proto/api/user.proto",
                Language::Protobuf,
                &ImportSpec {
                    raw: "common/types.proto".to_string(),
                    kind: ImportKind::RelativeOrPath,
                    symbols: vec![],
                    line: 1,
                }
            ),
            vec!["proto/common/types.proto"]
        );
        assert_eq!(
            resolver.resolve_import(
                "infra/main.tf",
                Language::Terraform,
                &ImportSpec {
                    raw: "./modules/vpc".to_string(),
                    kind: ImportKind::RelativeOrPath,
                    symbols: vec![],
                    line: 1,
                }
            ),
            vec!["infra/modules/vpc/main.tf", "infra/modules/vpc/outputs.tf"]
        );

        let files = vec![
            DiscoveredFile {
                rel_path: "a.java".to_string(),
                mtime_secs: 1,
                size_bytes: 10,
                language: Language::Java,
            },
            DiscoveredFile {
                rel_path: "b.java".to_string(),
                mtime_secs: 1,
                size_bytes: 10,
                language: Language::Java,
            },
            DiscoveredFile {
                rel_path: "main.tf".to_string(),
                mtime_secs: 1,
                size_bytes: 10,
                language: Language::Terraform,
            },
        ];
        let counts = count_nodes_by_language(&files);
        assert_eq!(counts.get("java"), Some(&2));
        assert_eq!(counts.get("terraform"), Some(&1));
    }
}
