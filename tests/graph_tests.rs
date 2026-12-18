// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crew_graph::graph::{
    build_and_persist, check_staleness, is_entrypoint_path, module_prefix_for_path,
    resolve_path_within_root, BuildOptions, CodeGraph, GraphError, GRAPH_CACHE_FILE_NAME,
    GRAPH_CACHE_REL_PATH, GRAPH_CACHE_SCHEMA, GRAPH_DIR_NAME, GRAPH_FILE_NAME, GRAPH_REL_PATH,
};
use crew_graph::json::{parse_json, JsonVal};
use crew_graph::lang::scan_source;
use crew_graph::query::{
    execute_request, parse_cli_args, read_paths_from_reader, sanitize_dot_label,
    sanitize_mermaid_label, CliAction, CliError, MAX_OUTPUT_BYTES, QUERY_SCHEMA,
};
use crew_graph::walk::{is_test_path, Language, WalkError, WalkLimits};

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempWorkspace {
    root: PathBuf,
}

impl TempWorkspace {
    fn new(label: &str) -> Self {
        let pid = std::process::id();
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "crew-graph-it-{label}-{pid}-{seq}-{nanos}"
        ));
        fs::create_dir_all(&root).expect("create temp workspace");
        Self { root }
    }

    fn path(&self) -> &Path {
        &self.root
    }

    fn write(&self, rel: &str, content: &str) {
        let full = self.root.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).expect("create parent dirs");
        }
        fs::write(full, content).expect("write fixture file");
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_crew-graph")
}

fn run_cli(args: &[&str]) -> std::process::Output {
    Command::new(bin_path())
        .args(args)
        .output()
        .expect("spawn crew-graph binary")
}

fn run_cli_with_stdin(args: &[&str], stdin_data: &[u8]) -> std::process::Output {
    let mut child = Command::new(bin_path())
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn crew-graph binary with stdin");
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(stdin_data).expect("write stdin");
    }
    child.wait_with_output().expect("wait crew-graph binary")
}

fn parse_cli_json_with_stdin(args: &[&str], stdin_data: &[u8]) -> (JsonVal, usize) {
    let out = run_cli_with_stdin(args, stdin_data);
    assert!(
        out.status.success(),
        "CLI failed for {:?}\nstdout: {}\nstderr: {}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let byte_len = out.stdout.len();
    assert!(
        byte_len <= MAX_OUTPUT_BYTES,
        "CLI stdout exceeded {MAX_OUTPUT_BYTES} bytes ({byte_len} bytes) for {:?}",
        args
    );
    let text = String::from_utf8(out.stdout).expect("stdout must be valid UTF-8");
    let parsed = parse_json(text.trim()).expect("stdout must be valid JSON");
    assert_eq!(
        parsed.get("ok").and_then(JsonVal::as_bool),
        Some(true),
        "expected ok=true in JSON response: {text}"
    );
    (parsed, byte_len)
}

fn parse_cli_json(args: &[&str]) -> (JsonVal, usize) {
    let out = run_cli(args);
    assert!(
        out.status.success(),
        "CLI failed for {:?}\nstdout: {}\nstderr: {}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let byte_len = out.stdout.len();
    assert!(
        byte_len <= MAX_OUTPUT_BYTES,
        "CLI stdout exceeded {MAX_OUTPUT_BYTES} bytes ({byte_len} bytes) for {:?}",
        args
    );
    let text = String::from_utf8(out.stdout).expect("stdout must be valid UTF-8");
    let parsed = parse_json(text.trim()).expect("stdout must be valid JSON");
    assert_eq!(
        parsed.get("ok").and_then(JsonVal::as_bool),
        Some(true),
        "expected ok=true in JSON response: {text}"
    );
    (parsed, byte_len)
}

#[test]
fn all_25_languages_strip_comments_strings_and_extract_imports_and_symbols() {
    struct LangCase {
        lang: Language,
        src: &'static str,
        expected_imports: &'static [&'static str],
        forbidden_imports: &'static [&'static str],
        expected_defs: &'static [&'static str],
        forbidden_defs: &'static [&'static str],
    }

    let cases = vec![
        LangCase {
            lang: Language::JavaScript,
            src: r#"
// import fakeLine from './fake_line.js';
/* require('./fake_block.js') */
const decoy = "require('./fake_str.js'); function fakeJs() {}";
const util = require('./util.cjs');
import { helper } from './helper.mjs';
export function runJs() { return helper(util); }
"#,
            expected_imports: &["./util.cjs", "./helper.mjs"],
            forbidden_imports: &["./fake_line.js", "./fake_block.js", "./fake_str.js"],
            expected_defs: &["runJs"],
            forbidden_defs: &["fakeJs"],
        },
        LangCase {
            lang: Language::TypeScript,
            src: r#"
// import { ghost } from './ghost';
const s = `import('./fake_tpl')`;
import type { Config } from './config';
export { initCore } from './core';
export interface ServiceSpec { name: string; }
export class EngineRunner {}
"#,
            expected_imports: &["./config", "./core"],
            forbidden_imports: &["./ghost", "./fake_tpl"],
            expected_defs: &["ServiceSpec", "EngineRunner"],
            forbidden_defs: &[],
        },
        LangCase {
            lang: Language::Vue,
            src: r#"
<template><div>Vue's template</div></template>
<!-- <script>import './fake_vue.ts'</script> -->
<script setup lang="ts">
// import './fake_vue_comment.ts'
import Widget from './Widget.vue';
export function mountVue() { return Widget; }
</script>
"#,
            expected_imports: &["./Widget.vue"],
            forbidden_imports: &["./fake_vue.ts", "./fake_vue_comment.ts"],
            expected_defs: &["mountVue"],
            forbidden_defs: &[],
        },
        LangCase {
            lang: Language::Svelte,
            src: r#"
<!-- <script>import './fake_svelte.js'</script> -->
<script lang="ts">
/* import './fake_svelte_block.js' */
import Store from './store.ts';
export const svelteReady = true;
</script>
<main>{svelteReady}</main>
"#,
            expected_imports: &["./store.ts"],
            forbidden_imports: &["./fake_svelte.js", "./fake_svelte_block.js"],
            expected_defs: &["svelteReady"],
            forbidden_defs: &[],
        },
        LangCase {
            lang: Language::Astro,
            src: r#"---
// import FakeAstro from './fake_astro.astro';
import BaseLayout from './BaseLayout.astro';
export const astroTitle = "import './fake_astro_str.js'";
---
<BaseLayout><h1>{astroTitle}</h1></BaseLayout>
"#,
            expected_imports: &["./BaseLayout.astro"],
            forbidden_imports: &["./fake_astro.astro", "./fake_astro_str.js"],
            expected_defs: &["astroTitle"],
            forbidden_defs: &[],
        },
        LangCase {
            lang: Language::Rust,
            src: r##"
// use crate::fake_line;
/* outer /* nested mod fake_nested; */ */
const RAW: &str = r#"mod fake_raw; fn fake_rs() {}"#;
mod engine;
use crate::engine::Runner;
pub struct GraphCore;
pub fn boot_rust() -> Runner { todo!() }
"##,
            expected_imports: &["engine", "crate::engine::Runner"],
            forbidden_imports: &["crate::fake_line", "fake_nested", "fake_raw"],
            expected_defs: &["GraphCore", "boot_rust"],
            forbidden_defs: &["fake_rs"],
        },
        LangCase {
            lang: Language::Python,
            src: r#"
"""
import fake_docstring
def fake_py(): pass
"""
# from .fake_comment import ghost
from .utils import clean
import pkg.core
async def run_py():
    return clean()
class PyWorker:
    pass
"#,
            expected_imports: &["utils", "pkg.core"],
            forbidden_imports: &["fake_docstring", "fake_comment"],
            expected_defs: &["run_py", "PyWorker"],
            forbidden_defs: &["fake_py"],
        },
        LangCase {
            lang: Language::Go,
            src: r#"
package service
// import "fake/comment"
/* import "fake/block" */
import (
    "fmt"
    "example.com/app/internal/store"
)
const note = `import "fake/raw"`
type GoEngine struct{}
func RunGo() { fmt.Println(store.Name) }
"#,
            expected_imports: &["fmt", "example.com/app/internal/store"],
            forbidden_imports: &["fake/comment", "fake/block", "fake/raw"],
            expected_defs: &["GoEngine", "RunGo"],
            forbidden_defs: &[],
        },
        LangCase {
            lang: Language::Java,
            src: r#"
package com.example.app;
// import com.example.FakeLine;
/* import com.example.FakeBlock; */
import com.example.core.JavaCore;
public class JavaApp {
    String s = "import com.example.FakeStr;";
    public void start() {}
}
"#,
            expected_imports: &["com.example.core.JavaCore"],
            forbidden_imports: &[
                "com.example.FakeLine",
                "com.example.FakeBlock",
                "com.example.FakeStr",
            ],
            expected_defs: &["JavaApp"],
            forbidden_defs: &[],
        },
        LangCase {
            lang: Language::Kotlin,
            src: r#"
package com.example.kt
/* outer /* nested import com.example.FakeKt */ */
import com.example.kt.KtHelper
object KtRegistry
fun launchKt() = KtHelper()
"#,
            expected_imports: &["com.example.kt.KtHelper"],
            forbidden_imports: &["com.example.FakeKt"],
            expected_defs: &["KtRegistry", "launchKt"],
            forbidden_defs: &[],
        },
        LangCase {
            lang: Language::Scala,
            src: r#"
package com.example.sc
// import com.example.FakeScala
import com.example.sc.ScalaCore
trait ScalaService
def runScala(): Unit = ()
"#,
            expected_imports: &["com.example.sc.ScalaCore"],
            forbidden_imports: &["com.example.FakeScala"],
            expected_defs: &["ScalaService", "runScala"],
            forbidden_defs: &[],
        },
        LangCase {
            lang: Language::C,
            src: r#"
// #include "fake_c_line.h"
/* #include "fake_c_block.h" */
#include "core_c.h"
struct CNode { int id; };
int run_c(void) { return 0; }
"#,
            expected_imports: &["core_c.h"],
            forbidden_imports: &["fake_c_line.h", "fake_c_block.h"],
            expected_defs: &["CNode", "run_c"],
            forbidden_defs: &[],
        },
        LangCase {
            lang: Language::Cpp,
            src: r#"
// #include "fake_cpp.hpp"
#include "engine/cpp_core.hpp"
class CppGraph {
public:
    int count;
};
int run_cpp() { return 1; }
"#,
            expected_imports: &["engine/cpp_core.hpp"],
            forbidden_imports: &["fake_cpp.hpp"],
            expected_defs: &["CppGraph", "run_cpp"],
            forbidden_defs: &[],
        },
        LangCase {
            lang: Language::ObjC,
            src: r#"
/* #import "FakeObjC.h" */
#import "ObjCCore.h"
@interface ObjCRunner
@end
"#,
            expected_imports: &["ObjCCore.h"],
            forbidden_imports: &["FakeObjC.h"],
            expected_defs: &["ObjCRunner"],
            forbidden_defs: &[],
        },
        LangCase {
            lang: Language::CSharp,
            src: r#"
// using Fake.Namespace;
namespace App.Runner;
using App.Core;
public record CSharpEvent(string Id);
public class CSharpEngine {}
"#,
            expected_imports: &["App.Core"],
            forbidden_imports: &["Fake.Namespace"],
            expected_defs: &["CSharpEvent", "CSharpEngine"],
            forbidden_defs: &[],
        },
        LangCase {
            lang: Language::Ruby,
            src: r#"
# require_relative './fake_ruby'
msg = "require './fake_ruby_str'"
require_relative './ruby_core'
module RubyApp
  class RubyRunner
    def execute
      msg
    end
  end
end
"#,
            expected_imports: &["./ruby_core"],
            forbidden_imports: &["./fake_ruby", "./fake_ruby_str"],
            expected_defs: &["RubyApp", "RubyRunner", "execute"],
            forbidden_defs: &[],
        },
        LangCase {
            lang: Language::Php,
            src: r#"<?php
// use App\Fake\Ghost;
/* require_once './fake_php.php'; */
namespace App\Http;
use App\Core\PhpAuth;
require_once './bootstrap.php';
class PhpController {
    function handle() {}
}
"#,
            expected_imports: &["App\\Core\\PhpAuth", "./bootstrap.php"],
            forbidden_imports: &["App\\Fake\\Ghost", "./fake_php.php"],
            expected_defs: &["PhpController", "handle"],
            forbidden_defs: &[],
        },
        LangCase {
            lang: Language::Swift,
            src: r#"
/* nested /* import FakeSwift */ */
import SwiftCore
protocol SwiftRunnable {}
struct SwiftEngine: SwiftRunnable {}
func bootSwift() {}
"#,
            expected_imports: &["SwiftCore"],
            forbidden_imports: &["FakeSwift"],
            expected_defs: &["SwiftRunnable", "SwiftEngine", "bootSwift"],
            forbidden_defs: &[],
        },
        LangCase {
            lang: Language::Dart,
            src: r#"
// import 'fake_dart.dart';
import 'package:demo/core/dart_core.dart';
export 'widgets/dart_card.dart';
class DartApp {}
mixin DartMixin {}
"#,
            expected_imports: &["package:demo/core/dart_core.dart", "widgets/dart_card.dart"],
            forbidden_imports: &["fake_dart.dart"],
            expected_defs: &["DartApp", "DartMixin"],
            forbidden_defs: &[],
        },
        LangCase {
            lang: Language::Elixir,
            src: r#"
defmodule Demo.Web do
  # alias Demo.FakeLine
  @doc """
  alias Demo.FakeDoc
  """
  alias Demo.Core.Worker
  def run_ex(), do: Worker
end
"#,
            expected_imports: &["Demo.Core.Worker"],
            forbidden_imports: &["Demo.FakeLine", "Demo.FakeDoc"],
            expected_defs: &["Demo.Web", "run_ex"],
            forbidden_defs: &[],
        },
        LangCase {
            lang: Language::Zig,
            src: r#"
// const fake = @import("./fake.zig");
const util = @import("./zig_util.zig");
pub const ZigNode = struct { id: u32 };
pub fn runZig() void {}
"#,
            expected_imports: &["./zig_util.zig"],
            forbidden_imports: &["./fake.zig"],
            expected_defs: &["ZigNode", "runZig"],
            forbidden_defs: &[],
        },
        LangCase {
            lang: Language::Lua,
            src: r#"
--[[
  require("fake.lua.block")
]]
-- dofile("fake_lua_line.lua")
local core = require("app.lua_core")
dofile("scripts/lua_init.lua")
function start_lua() return core end
"#,
            expected_imports: &["app.lua_core", "scripts/lua_init.lua"],
            forbidden_imports: &["fake.lua.block", "fake_lua_line.lua"],
            expected_defs: &["start_lua"],
            forbidden_defs: &[],
        },
        LangCase {
            lang: Language::Shell,
            src: r#"#!/usr/bin/env bash
# source ./fake_shell.sh
echo "source ./fake_quoted.sh"
source ./lib/sh_common.sh
. ./lib/sh_env.sh
deploy_service() {
  echo "ok"
}
"#,
            expected_imports: &["./lib/sh_common.sh", "./lib/sh_env.sh"],
            forbidden_imports: &["./fake_shell.sh", "./fake_quoted.sh"],
            expected_defs: &["deploy_service"],
            forbidden_defs: &[],
        },
        LangCase {
            lang: Language::Protobuf,
            src: r#"
// import "fake_proto.proto";
syntax = "proto3";
package api.v1;
import "common/shared.proto";
message PingRequest { string id = 1; }
service PingService {
  rpc Ping(PingRequest) returns (PingRequest);
}
"#,
            expected_imports: &["common/shared.proto"],
            forbidden_imports: &["fake_proto.proto"],
            expected_defs: &["PingRequest", "PingService", "Ping"],
            forbidden_defs: &[],
        },
        LangCase {
            lang: Language::Terraform,
            src: r#"
# module "fake_mod" { source = "./modules/fake" }
/* module "fake_block" { source = "./modules/fake_block" } */
module "network" {
  source = "./modules/network"
}
resource "aws_vpc" "main" {}
output "vpc_arn" { value = module.network.arn }
"#,
            expected_imports: &["./modules/network"],
            forbidden_imports: &["./modules/fake", "./modules/fake_block"],
            expected_defs: &["network", "aws_vpc.main"],
            forbidden_defs: &["fake_mod", "fake_block"],
        },
    ];

    // Confirm we covered all 25 distinct Language variants.
    let covered: BTreeSet<Language> = cases.iter().map(|c| c.lang).collect();
    assert_eq!(covered.len(), 25, "test matrix must cover all 25 languages");

    for case in cases {
        let scanned = scan_source(case.lang, case.src);
        let imports: Vec<&str> = scanned.imports.iter().map(|i| i.raw.as_str()).collect();
        let defs: Vec<&str> = scanned.definitions.iter().map(|d| d.name.as_str()).collect();

        for expected in case.expected_imports {
            assert!(
                imports.contains(expected),
                "{:?}: missing expected import {:?}; got {:?}",
                case.lang,
                expected,
                imports
            );
        }
        for forbidden in case.forbidden_imports {
            assert!(
                !imports.contains(forbidden),
                "{:?}: comment/string decoy import {:?} leaked into {:?}",
                case.lang,
                forbidden,
                imports
            );
        }
        for expected in case.expected_defs {
            assert!(
                defs.contains(expected),
                "{:?}: missing expected definition {:?}; got {:?}",
                case.lang,
                expected,
                defs
            );
        }
        for forbidden in case.forbidden_defs {
            assert!(
                !defs.contains(forbidden),
                "{:?}: comment/string decoy definition {:?} leaked into {:?}",
                case.lang,
                forbidden,
                defs
            );
        }
    }
}

#[test]
fn end_to_end_polyglot_workspace_resolves_edges_and_reports_all_languages() {
    let ws = TempWorkspace::new("polyglot");

    // 25 languages, each with at least one file and local edges across major stacks.
    ws.write("web/app.js", "import { fmt } from './fmt.ts';\nexport function bootJs() { return fmt(); }\n");
    ws.write("web/fmt.ts", "export function fmt(): string { return 'ok'; }\n");
    ws.write("web/App.vue", "<script setup lang=\"ts\">\nimport { fmt } from './fmt.ts';\nexport const vueOk = fmt();\n</script>\n");
    ws.write("web/Panel.svelte", "<script lang=\"ts\">\nimport { fmt } from './fmt.ts';\nexport const svelteOk = fmt();\n</script>\n");
    ws.write("web/Page.astro", "---\nimport { fmt } from './fmt.ts';\nexport const astroOk = fmt();\n---\n<p>{astroOk}</p>\n");
    ws.write("rs/lib.rs", "mod core_mod;\npub fn rs_entry() { core_mod::work(); }\n");
    ws.write("rs/core_mod.rs", "pub fn work() {}\n");
    ws.write("py/app.py", "from .helper import py_helper\ndef py_main():\n    return py_helper()\n");
    ws.write("py/helper.py", "def py_helper():\n    return 1\n");
    ws.write("go/cmd/main.go", "package main\nimport \"example.com/poly/go/pkg\"\nfunc main() { pkg.GoHelp() }\n");
    ws.write("go/pkg/help.go", "package pkg\nfunc GoHelp() {}\n");
    ws.write("jvm/src/main/java/com/acme/App.java", "package com.acme;\nimport com.acme.Core;\npublic class App {}\n");
    ws.write("jvm/src/main/java/com/acme/Core.java", "package com.acme;\npublic class Core {}\n");
    ws.write("jvm/src/main/kotlin/com/acme/KtMain.kt", "package com.acme\nfun ktMain() {}\n");
    ws.write("jvm/src/main/scala/com/acme/ScMain.scala", "package com.acme\nobject ScMain\n");
    ws.write("native_c/main.c", "#include \"util.h\"\nint main(void) { return 0; }\n");
    ws.write("native_c/util.h", "int c_util(void);\n");
    ws.write("native_cpp/app.cpp", "#include \"engine.hpp\"\nint cpp_main() { return 0; }\n");
    ws.write("native_cpp/engine.hpp", "class CppEngine {};\n");
    ws.write("objc/Main.m", "#import \"../native_c/util.h\"\n@interface ObjcApp\n@end\n");
    ws.write("cs/Program.cs", "namespace Demo;\npublic class Program {}\n");
    ws.write("rb/main.rb", "require_relative './lib'\nclass RbMain; end\n");
    ws.write("rb/lib.rb", "module RbLib; end\n");
    ws.write("php/src/Index.php", "<?php\nrequire_once './Helper.php';\nclass Index {}\n");
    ws.write("php/src/Helper.php", "<?php\nclass Helper {}\n");
    ws.write("swift/App.swift", "struct SwiftApp {}\n");
    ws.write("dart/lib/main.dart", "import 'package:poly/util.dart';\nclass DartMain {}\n");
    ws.write("dart/lib/util.dart", "class DartUtil {}\n");
    ws.write("elixir/lib/demo/web.ex", "defmodule Demo.Web do\n  alias Demo.Core\nend\n");
    ws.write("elixir/lib/demo/core.ex", "defmodule Demo.Core do\nend\n");
    ws.write("zig/main.zig", "const u = @import(\"./util.zig\");\npub fn main() void {}\n");
    ws.write("zig/util.zig", "pub fn help() void {}\n");
    ws.write("lua/init.lua", "local c = require(\"config\")\nfunction lua_main() return c end\n");
    ws.write("lua/config.lua", "return {}\n");
    ws.write("scripts/deploy.sh", "#!/usr/bin/env bash\nsource ./common.sh\ndeploy() { :; }\n");
    ws.write("scripts/common.sh", "#!/usr/bin/env bash\ncommon_fn() { :; }\n");
    ws.write("proto/api.proto", "syntax = \"proto3\";\nimport \"common.proto\";\nmessage Req {}\n");
    ws.write("proto/common.proto", "syntax = \"proto3\";\nmessage Shared {}\n");
    ws.write("infra/main.tf", "module \"vpc\" {\n  source = \"./modules/vpc\"\n}\n");
    ws.write("infra/modules/vpc/main.tf", "resource \"aws_vpc\" \"this\" {}\n");

    let graph = build_and_persist(ws.path(), BuildOptions::default()).expect("build polyglot");

    // All 25 language identifiers must appear in `by_language`.
    assert_eq!(
        graph.stats.by_language.len(),
        25,
        "expected all 25 languages in stats.by_language; got {:?}",
        graph.stats.by_language
    );

    let edge_set: BTreeSet<(&str, &str)> = graph
        .edges
        .iter()
        .map(|e| (e.from.as_str(), e.to.as_str()))
        .collect();

    let expected_edges = [
        ("web/app.js", "web/fmt.ts"),
        ("web/App.vue", "web/fmt.ts"),
        ("web/Panel.svelte", "web/fmt.ts"),
        ("web/Page.astro", "web/fmt.ts"),
        ("rs/lib.rs", "rs/core_mod.rs"),
        ("py/app.py", "py/helper.py"),
        ("go/cmd/main.go", "go/pkg/help.go"),
        (
            "jvm/src/main/java/com/acme/App.java",
            "jvm/src/main/java/com/acme/Core.java",
        ),
        ("native_c/main.c", "native_c/util.h"),
        ("native_cpp/app.cpp", "native_cpp/engine.hpp"),
        ("objc/Main.m", "native_c/util.h"),
        ("rb/main.rb", "rb/lib.rb"),
        ("php/src/Index.php", "php/src/Helper.php"),
        ("dart/lib/main.dart", "dart/lib/util.dart"),
        ("elixir/lib/demo/web.ex", "elixir/lib/demo/core.ex"),
        ("zig/main.zig", "zig/util.zig"),
        ("lua/init.lua", "lua/config.lua"),
        ("scripts/deploy.sh", "scripts/common.sh"),
        ("proto/api.proto", "proto/common.proto"),
        ("infra/main.tf", "infra/modules/vpc/main.tf"),
    ];

    for edge in expected_edges {
        assert!(
            edge_set.contains(&edge),
            "missing expected resolved edge {:?}; edges={:?}",
            edge,
            edge_set
        );
    }
}

#[cfg(unix)]
#[test]
fn symlink_refusal_on_root_subdirs_files_graph_store_and_out_path() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let ws = TempWorkspace::new("symlinks");
    let outside = TempWorkspace::new("outside");

    ws.write("src/real.ts", "export const ok = 1;\n");
    outside.write("secret.ts", "export const leakedSecret = 'nope';\n");
    outside.write("victim.json", "{\"original\":true}\n");

    // 1. Symlinked `--root` must be refused by library and CLI binary.
    let link_root = outside.path().join("linked-root");
    symlink(ws.path(), &link_root).expect("create symlink root");
    let root_err = build_and_persist(&link_root, BuildOptions::default()).unwrap_err();
    assert!(matches!(root_err, GraphError::Walk(WalkError::SymlinkRefused(_))));

    let cli_root_out = run_cli(&["build", "--json", "--root", link_root.to_str().unwrap()]);
    assert!(!cli_root_out.status.success(), "CLI must refuse symlink --root");

    // 2. Symlinked ancestor of `--root` must also be refused.
    let nested_under_link = link_root.join("src");
    let anc_err = build_and_persist(&nested_under_link, BuildOptions::default()).unwrap_err();
    assert!(matches!(anc_err, GraphError::Walk(WalkError::SymlinkRefused(_))));

    // 3. Symlinked subdirectory and symlinked source file inside `--root` must be skipped,
    //    never traversed or indexed.
    symlink(outside.path(), ws.path().join("src/linked_dir")).expect("symlink subdir");
    symlink(
        outside.path().join("secret.ts"),
        ws.path().join("src/linked_file.ts"),
    )
    .expect("symlink file");

    let g = build_and_persist(ws.path(), BuildOptions::default()).expect("build skipping symlinks");
    assert_eq!(g.stats.node_count, 1, "only src/real.ts should be indexed");
    assert_eq!(g.nodes[0].file, "src/real.ts");
    assert!(
        g.stats.walk.skipped_symlinks >= 2,
        "expected >= 2 skipped symlinks, got {}",
        g.stats.walk.skipped_symlinks
    );
    assert!(
        !g.symbols.contains_key("leakedSecret"),
        "outside symlink target must never be read"
    );

    // Verify `.crew/graph.json` is persisted with 0600 mode.
    let graph_file = ws.path().join(GRAPH_DIR_NAME).join(GRAPH_FILE_NAME);
    let mode = fs::symlink_metadata(&graph_file)
        .expect("stat graph.json")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600, "graph.json must have 0600 permissions");

    // 4. Symlinked `--out` file must be refused and victim outside must remain untouched.
    let out_link = ws.path().join("reports");
    fs::create_dir_all(&out_link).unwrap();
    symlink(outside.path().join("victim.json"), out_link.join("out.json")).unwrap();
    let cli_out_link = run_cli(&[
        "stats",
        "--json",
        "--root",
        ws.path().to_str().unwrap(),
        "--out",
        "reports/out.json",
    ]);
    assert!(
        !cli_out_link.status.success(),
        "CLI must refuse symlinked --out target"
    );
    assert_eq!(
        fs::read_to_string(outside.path().join("victim.json")).unwrap(),
        "{\"original\":true}\n"
    );

    // 5. Symlinked `.crew/graph.json` must be refused on rebuild.
    fs::remove_file(&graph_file).unwrap();
    symlink(outside.path().join("victim.json"), &graph_file).unwrap();
    let file_err = build_and_persist(ws.path(), BuildOptions::default()).unwrap_err();
    assert!(matches!(file_err, GraphError::Walk(WalkError::SymlinkRefused(_))));
    assert_eq!(
        fs::read_to_string(outside.path().join("victim.json")).unwrap(),
        "{\"original\":true}\n"
    );

    // 6. Symlinked `.crew` directory itself must be refused.
    fs::remove_dir_all(ws.path().join(GRAPH_DIR_NAME)).unwrap();
    symlink(outside.path(), ws.path().join(GRAPH_DIR_NAME)).unwrap();
    let dir_err = build_and_persist(ws.path(), BuildOptions::default()).unwrap_err();
    assert!(matches!(dir_err, GraphError::Walk(WalkError::SymlinkRefused(_))));
}

#[test]
fn path_traversal_and_protected_out_path_are_rejected() {
    let ws = TempWorkspace::new("traversal");
    ws.write("src/a.ts", "export const a = 1;\n");

    assert!(matches!(
        resolve_path_within_root(ws.path(), "../outside.ts"),
        Err(WalkError::PathTraversal(_))
    ));
    assert!(matches!(
        resolve_path_within_root(ws.path(), "src/../../outside.ts"),
        Err(WalkError::PathTraversal(_))
    ));

    // CLI rejects traversal in target file and `--out`, and rejects overwriting graph.json.
    for bad_args in [
        vec!["deps", "../outside.ts", "--json"],
        vec!["rdeps", "src/../../outside.ts", "--json"],
        vec!["blast-radius", "../outside.ts", "--json"],
        vec!["stats", "--json", "--out", "../escape.json"],
        vec!["stats", "--json", "--out", GRAPH_REL_PATH],
    ] {
        let mut full = bad_args;
        full.push("--root");
        full.push(ws.path().to_str().unwrap());
        let out = run_cli(&full);
        assert!(
            !out.status.success(),
            "expected failure for {:?}, stdout={}",
            full,
            String::from_utf8_lossy(&out.stdout)
        );
    }
}

#[test]
fn incremental_rebuild_cache_hits_modified_rescan_deleted_prune_and_force() {
    let ws = TempWorkspace::new("incremental");
    ws.write("src/a.ts", "import { b } from './b';\nexport function fnA() { return b(); }\n");
    ws.write("src/b.ts", "import { c } from './c';\nexport function b() { return c(); }\n");
    ws.write("src/c.ts", "export function c() { return 1; }\n");
    ws.write("src/obsolete.ts", "export const oldOnly = true;\n");

    // 1. Cold build
    let g1 = build_and_persist(ws.path(), BuildOptions::default()).expect("cold build");
    assert_eq!(g1.stats.node_count, 4);
    assert_eq!(g1.stats.cache_hits, 0);
    assert_eq!(g1.stats.rescanned, 4);
    assert!(g1.symbols.contains_key("oldOnly"));

    // 2. Warm rebuild with zero changes -> 4/4 cache hits
    let g2 = build_and_persist(ws.path(), BuildOptions::default()).expect("warm build");
    assert_eq!(g2.stats.node_count, 4);
    assert_eq!(g2.stats.cache_hits, 4);
    assert_eq!(g2.stats.rescanned, 0);

    // 3. Modify 1 file (different size) -> 3 cache hits, 1 rescan
    ws.write(
        "src/c.ts",
        "export function c() { return 42; }\nexport const newlyAddedSymbol = 'fresh';\n",
    );
    let g3 = build_and_persist(ws.path(), BuildOptions::default()).expect("modified build");
    assert_eq!(g3.stats.cache_hits, 3);
    assert_eq!(g3.stats.rescanned, 1);
    assert!(g3.symbols.contains_key("newlyAddedSymbol"));

    // 4. Delete obsolete file + add new file -> 3 cache hits, 1 rescan, obsolete pruned
    fs::remove_file(ws.path().join("src/obsolete.ts")).unwrap();
    ws.write("src/d.ts", "import { fnA } from './a';\nexport function fnD() { return fnA(); }\n");
    let g4 = build_and_persist(ws.path(), BuildOptions::default()).expect("add+delete build");
    assert_eq!(g4.stats.node_count, 4);
    assert_eq!(g4.stats.cache_hits, 3);
    assert_eq!(g4.stats.rescanned, 1);
    assert!(g4.node("src/obsolete.ts").is_none());
    assert!(!g4.symbols.contains_key("oldOnly"));
    assert!(g4.symbols.contains_key("fnD"));

    // 5. Force rebuild ignores cache completely
    let g5 = build_and_persist(
        ws.path(),
        BuildOptions {
            force: true,
            limits: WalkLimits::default(),
            owner: None,
            jobs: None,
        },
    )
    .expect("force build");
    assert_eq!(g5.stats.cache_hits, 0);
    assert_eq!(g5.stats.rescanned, 4);
}

#[test]
fn cycles_instability_bounded_blast_radius_and_symbol_lookup_via_cli() {
    let ws = TempWorkspace::new("algorithms");
    // Cycle 1: a -> b -> c -> a
    ws.write("src/a.ts", "import { stepB } from './b';\nexport function stepA() { return stepB(); }\n");
    ws.write("src/b.ts", "import { stepC } from './c';\nimport { sharedUtil } from './leaf';\nexport function stepB() { return stepC() + sharedUtil(); }\n");
    ws.write("src/c.ts", "import { stepA } from './a';\nexport function stepC() { return stepA(); }\n");
    // Self-loop: loop.ts -> loop.ts
    ws.write("src/loop.ts", "import { selfFn } from './loop';\nexport function selfFn() { return selfFn(); }\n");
    // Acyclic chain feeding into cycle: top -> mid -> a, and leaf <- b
    ws.write("src/top.ts", "import { runMid } from './mid';\nexport function runTop() { return runMid(); }\n");
    ws.write("src/mid.ts", "import { stepA } from './a';\nimport { sharedUtil } from './leaf';\nexport function runMid() { return stepA() + sharedUtil(); }\n");
    ws.write("src/leaf.ts", "export function sharedUtil() { return 7; }\nexport function sharedUtilExtra() { return 8; }\n");

    let root = ws.path().to_str().unwrap();

    // Build via CLI
    let (build_json, _) = parse_cli_json(&["build", "--json", "--root", root]);
    assert_eq!(build_json.get("nodeCount").and_then(JsonVal::as_usize), Some(7));
    assert_eq!(build_json.get("cycleCount").and_then(JsonVal::as_usize), Some(2));

    // Cycles via CLI: 3-node SCC + 1 self-loop
    let (cycles_json, _) = parse_cli_json(&["cycles", "--json", "--root", root]);
    let cycles = cycles_json.get("cycles").and_then(JsonVal::as_arr).unwrap();
    assert_eq!(cycles.len(), 2);
    assert_eq!(cycles[0].get("kind").and_then(JsonVal::as_str), Some("scc"));
    assert_eq!(cycles[0].get("size").and_then(JsonVal::as_usize), Some(3));
    assert_eq!(cycles[1].get("kind").and_then(JsonVal::as_str), Some("self-loop"));
    assert_eq!(cycles[1].get("size").and_then(JsonVal::as_usize), Some(1));

    // Deps & rdeps
    let (deps_json, _) = parse_cli_json(&["deps", "src/mid.ts", "--json", "--root", root]);
    let deps: Vec<&str> = deps_json
        .get("dependencies")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .iter()
        .filter_map(|v| v.get("file").and_then(JsonVal::as_str))
        .collect();
    assert_eq!(deps, vec!["src/a.ts", "src/leaf.ts"]);

    let (rdeps_json, _) = parse_cli_json(&["rdeps", "src/leaf.ts", "--json", "--root", root]);
    let rdeps: Vec<&str> = rdeps_json
        .get("dependents")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .iter()
        .filter_map(|v| v.get("file").and_then(JsonVal::as_str))
        .collect();
    assert_eq!(rdeps, vec!["src/b.ts", "src/mid.ts"]);
    assert_eq!(rdeps_json.get("instability").and_then(JsonVal::as_f64), Some(0.0));

    // Bounded blast-radius at depth=1 vs depth=2 on `src/leaf.ts`
    let (br1_json, _) = parse_cli_json(&[
        "blast-radius",
        "src/leaf.ts",
        "--depth",
        "1",
        "--json",
        "--root",
        root,
    ]);
    assert_eq!(br1_json.get("maxDepth").and_then(JsonVal::as_usize), Some(1));
    assert_eq!(br1_json.get("downstreamCount").and_then(JsonVal::as_usize), Some(0));
    let up1: Vec<&str> = br1_json
        .get("upstream")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .iter()
        .filter_map(|v| v.get("file").and_then(JsonVal::as_str))
        .collect();
    assert_eq!(up1, vec!["src/b.ts", "src/mid.ts"]);

    let (br2_json, _) = parse_cli_json(&[
        "blast-radius",
        "src/leaf.ts",
        "--depth",
        "2",
        "--json",
        "--root",
        root,
    ]);
    let up2: Vec<&str> = br2_json
        .get("upstream")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .iter()
        .filter_map(|v| v.get("file").and_then(JsonVal::as_str))
        .collect();
    assert!(up2.contains(&"src/a.ts"), "depth=2 should reach src/a.ts via src/b.ts");
    assert!(up2.contains(&"src/top.ts"), "depth=2 should reach src/top.ts via src/mid.ts");

    // Symbol lookup returns definitions, exports, references, and partial matches
    let (sym_json, _) = parse_cli_json(&["symbol", "sharedUtil", "--json", "--root", root]);
    assert_eq!(sym_json.get("definitionCount").and_then(JsonVal::as_usize), Some(1));
    let exported_by: Vec<&str> = sym_json
        .get("exportedBy")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .iter()
        .filter_map(JsonVal::as_str)
        .collect();
    assert_eq!(exported_by, vec!["src/leaf.ts"]);

    let referenced_in: Vec<&str> = sym_json
        .get("referencedIn")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .iter()
        .filter_map(JsonVal::as_str)
        .collect();
    assert!(referenced_in.contains(&"src/b.ts"));
    assert!(referenced_in.contains(&"src/mid.ts"));

    let partials: Vec<&str> = sym_json
        .get("partialMatches")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .iter()
        .filter_map(JsonVal::as_str)
        .collect();
    assert!(partials.contains(&"sharedUtilExtra"));
}

#[test]
fn cli_stdout_never_exceeds_8192_utf8_bytes_on_large_synthetic_graph() {
    let ws = TempWorkspace::new("large-budget");

    // Build a large synthetic graph (~260 files):
    // - 1 central hub imported by 180 caller modules AND importing 60 leaf modules
    // - 25 distinct 2-node cycles to bloat `cycles` output
    // - Shared symbol `megaToken` referenced across 180 files
    let mut hub_src = String::new();
    for i in 0..60 {
        let leaf_path = format!(
            "packages/service_layer_{i:03}/components/leaf_component_{i:03}.ts"
        );
        ws.write(
            &leaf_path,
            &format!("export function leafFn_{i:03}() {{ return {i}; }}\n"),
        );
        hub_src.push_str(&format!(
            "import {{ leafFn_{i:03} }} from '../packages/service_layer_{i:03}/components/leaf_component_{i:03}';\n"
        ));
    }
    hub_src.push_str("export function megaToken() { return leafFn_000(); }\n");
    ws.write("core/central_hub_orchestrator.ts", &hub_src);

    for i in 0..180 {
        let caller_path = format!(
            "features/domain_area_{i:03}/handlers/request_handler_module_{i:03}.ts"
        );
        ws.write(
            &caller_path,
            &format!(
                "import {{ megaToken }} from '../../../core/central_hub_orchestrator';\nexport function handle_{i:03}() {{ return megaToken(); }}\n"
            ),
        );
    }

    for i in 0..25 {
        ws.write(
            &format!("cycles/ring_{i:03}_alpha_long_module_name.ts"),
            &format!(
                "import {{ beta_{i:03} }} from './ring_{i:03}_beta_long_module_name';\nexport function alpha_{i:03}() {{ return beta_{i:03}(); }}\n"
            ),
        );
        ws.write(
            &format!("cycles/ring_{i:03}_beta_long_module_name.ts"),
            &format!(
                "import {{ alpha_{i:03} }} from './ring_{i:03}_alpha_long_module_name';\nexport function beta_{i:03}() {{ return alpha_{i:03}(); }}\n"
            ),
        );
    }

    let root = ws.path().to_str().unwrap();

    // Every JSON subcommand must fit strictly within <= 8192 UTF-8 bytes.
    let commands: Vec<Vec<&str>> = vec![
        vec!["build", "--json", "--root", root],
        vec!["stats", "--json", "--root", root],
        vec!["deps", "core/central_hub_orchestrator.ts", "--json", "--root", root],
        vec![
            "rdeps",
            "core/central_hub_orchestrator.ts",
            "--json",
            "--out",
            "reports/full-rdeps.json",
            "--root",
            root,
        ],
        vec![
            "blast-radius",
            "core/central_hub_orchestrator.ts",
            "--depth",
            "4",
            "--json",
            "--out",
            "reports/full-blast.json",
            "--root",
            root,
        ],
        vec!["cycles", "--json", "--root", root],
        vec!["symbol", "megaToken", "--json", "--root", root],
        vec!["rdeps", "core/central_hub_orchestrator.ts", "--top", "5", "--json", "--root", root],
    ];

    let mut rdeps_json_opt = None;
    let mut blast_json_opt = None;
    for args in &commands {
        let (parsed, byte_len) = parse_cli_json(args);
        assert!(byte_len <= MAX_OUTPUT_BYTES);
        if args[0] == "rdeps" && args.contains(&"--out") {
            rdeps_json_opt = Some(parsed);
        } else if args[0] == "blast-radius" {
            blast_json_opt = Some(parsed);
        }
    }

    // `rdeps` on a 180-dependent hub MUST trigger truncation and write full untruncated `--out`.
    let rdeps_compact = rdeps_json_opt.expect("rdeps response");
    assert_eq!(
        rdeps_compact.get("truncated").and_then(JsonVal::as_bool),
        Some(true),
        "180-item rdeps must compact and set truncated=true"
    );
    let omitted = rdeps_compact
        .get("omitted")
        .and_then(JsonVal::as_usize)
        .unwrap_or(0);
    assert!(omitted > 0, "omitted must be > 0 when truncated");
    assert_eq!(
        rdeps_compact.get("fullReportPath").and_then(JsonVal::as_str),
        Some("reports/full-rdeps.json")
    );

    let full_rdeps_text =
        fs::read_to_string(ws.path().join("reports/full-rdeps.json")).expect("read full report");
    let full_rdeps = parse_json(&full_rdeps_text).expect("valid full report JSON");
    assert_eq!(
        full_rdeps
            .get("dependents")
            .and_then(JsonVal::as_arr)
            .map(<[JsonVal]>::len),
        Some(180),
        "full --out report must contain all 180 untruncated dependents"
    );

    // `blast-radius` on 180 upstream + 60 downstream MUST also compact cleanly with fullReportPath.
    let blast_compact = blast_json_opt.expect("blast-radius response");
    assert_eq!(
        blast_compact.get("truncated").and_then(JsonVal::as_bool),
        Some(true)
    );
    assert_eq!(
        blast_compact.get("fullReportPath").and_then(JsonVal::as_str),
        Some("reports/full-blast.json")
    );
    let full_blast = parse_json(
        &fs::read_to_string(ws.path().join("reports/full-blast.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        full_blast
            .get("upstream")
            .and_then(JsonVal::as_arr)
            .map(<[JsonVal]>::len),
        Some(180)
    );
    assert_eq!(
        full_blast
            .get("downstream")
            .and_then(JsonVal::as_arr)
            .map(<[JsonVal]>::len),
        Some(60)
    );

    // Human-readable output (without --json) must also stay <= 8192 bytes.
    let human_out = run_cli(&["rdeps", "core/central_hub_orchestrator.ts", "--root", root]);
    assert!(human_out.status.success());
    assert!(human_out.stdout.len() <= MAX_OUTPUT_BYTES);
}

#[test]
fn cli_flags_help_version_usage_errors_and_deterministic_graph_bytes() {
    // --help and --version exit 0
    let help_out = run_cli(&["--help"]);
    assert!(help_out.status.success());
    assert!(String::from_utf8_lossy(&help_out.stdout).contains("crew-graph"));

    let ver_out = run_cli(&["--version"]);
    assert!(ver_out.status.success());
    assert!(String::from_utf8_lossy(&ver_out.stdout).contains(env!("CARGO_PKG_VERSION")));

    // Invalid usage exits with code 2
    let usage_out = run_cli(&[]);
    assert_eq!(usage_out.status.code(), Some(2));
    assert!(matches!(
        parse_cli_args(["stats", "--depth", "2"]),
        Err(CliError::Usage(_))
    ));

    // Deterministic canonical `.crew/graph.json` across repeated forced rebuilds
    let ws = TempWorkspace::new("determinism");
    ws.write("src/b.ts", "export const b = 2;\n");
    ws.write("src/a.ts", "import { b } from './b';\nexport const a = b + 1;\n");

    // Seed `.crew/` directory first so both forced builds see identical directory entries.
    let req_seed = match parse_cli_args(["build", "--json", "--root", ws.path().to_str().unwrap()])
        .expect("parse")
    {
        CliAction::Run(r) => r,
        other => panic!("expected Run, got {other:?}"),
    };
    let _ = execute_request(&req_seed).expect("seed build");

    let req1 = match parse_cli_args([
        "build",
        "--force",
        "--json",
        "--root",
        ws.path().to_str().unwrap(),
    ])
    .expect("parse")
    {
        CliAction::Run(r) => r,
        other => panic!("expected Run, got {other:?}"),
    };
    let out1 = execute_request(&req1).expect("build 1");
    let bytes1 = fs::read(ws.path().join(GRAPH_REL_PATH)).expect("read graph 1");

    let req2 = match parse_cli_args([
        "build",
        "--force",
        "--json",
        "--root",
        ws.path().to_str().unwrap(),
    ])
    .expect("parse")
    {
        CliAction::Run(r) => r,
        other => panic!("expected Run, got {other:?}"),
    };
    let out2 = execute_request(&req2).expect("build 2");
    let bytes2 = fs::read(ws.path().join(GRAPH_REL_PATH)).expect("read graph 2");

    let strip_built_at = |raw: &str| -> String {
        let mut val = parse_json(raw).expect("valid json");
        if let Some(obj) = val.as_obj_mut() {
            assert!(
                obj.get("builtAt").and_then(JsonVal::as_u64).unwrap_or(0) > 0,
                "builtAt must be populated"
            );
            obj.insert("builtAt".to_string(), JsonVal::from(0u64));
        }
        val.to_compact_string()
    };

    assert_eq!(
        strip_built_at(&out1),
        strip_built_at(&out2),
        "CLI build --json output must be deterministic (modulo builtAt)"
    );
    assert_eq!(
        strip_built_at(&String::from_utf8(bytes1.clone()).unwrap()),
        strip_built_at(&String::from_utf8(bytes2).unwrap()),
        "persisted graph.json bytes must be deterministic (modulo builtAt)"
    );

    // Verify Cargo.toml licensing and zero-dependency invariants.
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let cargo_toml = fs::read_to_string(manifest_dir.join("Cargo.toml")).expect("read Cargo.toml");
    assert!(
        cargo_toml.contains("license = \"AGPL-3.0-only\""),
        "Cargo.toml must declare AGPL-3.0-only"
    );

    // Ensure no language keys are accidentally duplicated or unparseable in JSON round-trip.
    let parsed_graph = parse_json(&String::from_utf8(bytes1).unwrap()).expect("valid graph.json");
    let by_lang = parsed_graph
        .get("stats")
        .and_then(|s| s.get("byLanguage"))
        .and_then(JsonVal::as_obj)
        .expect("stats.byLanguage");
    let expected: BTreeMap<String, usize> = [("typescript".to_string(), 2)].into_iter().collect();
    let actual: BTreeMap<String, usize> = by_lang
        .iter()
        .map(|(k, v)| (k.clone(), v.as_usize().unwrap()))
        .collect();
    assert_eq!(actual, expected);
}

#[test]
fn solo_persona_to_flashmob_ownership_handoff() {
    let ws = TempWorkspace::new("ownership-handoff");
    ws.write("src/a.ts", "import { b } from './b';\nexport const a = b + 1;\n");
    ws.write("src/b.ts", "export const b = 42;\n");

    let cfg_dir = TempWorkspace::new("ownership-cfg");

    // 1. Solo persona build (no CrewFlashMob owner marker) succeeds and stamps owner=neckbeard.
    let solo_out = Command::new(bin_path())
        .env("CREW_CONFIG_DIR", cfg_dir.path())
        .args([
            "build",
            "--json",
            "--owner",
            "neckbeard",
            "--respect-owner",
            "--root",
            ws.path().to_str().unwrap(),
        ])
        .output()
        .expect("run solo build");
    assert!(
        solo_out.status.success(),
        "solo build failed: {}",
        String::from_utf8_lossy(&solo_out.stderr)
    );
    let solo_json = parse_json(&String::from_utf8_lossy(&solo_out.stdout)).expect("solo json");
    assert_eq!(solo_json.get("owner").and_then(JsonVal::as_str), Some("neckbeard"));
    assert!(solo_json.get("deferred").is_none());

    // 2. CrewFlashMob is installed -> writes $CREW_CONFIG_DIR/graph-owner.json and takes ownership.
    fs::write(
        cfg_dir.path().join("graph-owner.json"),
        "{\"schemaVersion\":1,\"owner\":\"crew-flashmob\"}\n",
    )
    .expect("write owner marker");

    let fm_out = Command::new(bin_path())
        .env("CREW_CONFIG_DIR", cfg_dir.path())
        .args([
            "build",
            "--json",
            "--owner",
            "crew-flashmob",
            "--root",
            ws.path().to_str().unwrap(),
        ])
        .output()
        .expect("run flashmob takeover");
    assert!(fm_out.status.success());
    let fm_json = parse_json(&String::from_utf8_lossy(&fm_out.stdout)).expect("fm json");
    assert_eq!(fm_json.get("owner").and_then(JsonVal::as_str), Some("crew-flashmob"));

    // 3. Subsequent solo persona build with --respect-owner defers cleanly without overwriting owner.
    let defer_out = Command::new(bin_path())
        .env("CREW_CONFIG_DIR", cfg_dir.path())
        .args([
            "build",
            "--json",
            "--owner",
            "neckbeard",
            "--respect-owner",
            "--root",
            ws.path().to_str().unwrap(),
        ])
        .output()
        .expect("run deferred build");
    assert!(defer_out.status.success());
    let defer_json = parse_json(&String::from_utf8_lossy(&defer_out.stdout)).expect("defer json");
    assert_eq!(defer_json.get("deferred").and_then(JsonVal::as_bool), Some(true));
    assert_eq!(defer_json.get("owner").and_then(JsonVal::as_str), Some("crew-flashmob"));
    assert_eq!(
        defer_json.get("reason").and_then(JsonVal::as_str),
        Some("owned-by-crew-flashmob")
    );

    // Persisted .crew/graph.json remains owned by crew-flashmob.
    let persisted = parse_json(&fs::read_to_string(ws.path().join(GRAPH_REL_PATH)).unwrap()).unwrap();
    assert_eq!(persisted.get("owner").and_then(JsonVal::as_str), Some("crew-flashmob"));

    // 4. Read-only query with --respect-owner still works cleanly.
    let stats_out = Command::new(bin_path())
        .env("CREW_CONFIG_DIR", cfg_dir.path())
        .args([
            "stats",
            "--json",
            "--owner",
            "neckbeard",
            "--respect-owner",
            "--root",
            ws.path().to_str().unwrap(),
        ])
        .output()
        .expect("run read-only stats");
    assert!(stats_out.status.success());
    let stats_json = parse_json(&String::from_utf8_lossy(&stats_out.stdout)).expect("stats json");
    assert_eq!(stats_json.get("owner").and_then(JsonVal::as_str), Some("crew-flashmob"));
    assert_eq!(stats_json.get("nodeCount").and_then(JsonVal::as_usize), Some(2));
}

#[test]
fn freshness_staleness_detection_and_refresh_respecting_owner() {
    let ws = TempWorkspace::new("freshness-staleness");
    ws.write("src/a.ts", "import { b } from './b';\nexport const a = b + 1;\n");
    ws.write("src/b.ts", "export const b = 42;\n");
    ws.write("src/c.ts", "export const c = 7;\n");

    let root = ws.path().to_str().unwrap();

    // 1. Initial build populates builtAt > 0 and is fresh.
    let (build_json, _) = parse_cli_json(&["build", "--json", "--root", root]);
    let built_at = build_json
        .get("builtAt")
        .and_then(JsonVal::as_u64)
        .unwrap_or(0);
    assert!(built_at > 0, "builtAt must be a positive Unix epoch timestamp");
    assert_eq!(build_json.get("stale").and_then(JsonVal::as_bool), Some(false));
    assert_eq!(build_json.get("staleFiles").and_then(JsonVal::as_usize), Some(0));

    // 2. Clean query reports stale=false, staleFiles=0.
    let (clean_stats, _) = parse_cli_json(&["stats", "--json", "--root", root]);
    assert_eq!(clean_stats.get("stale").and_then(JsonVal::as_bool), Some(false));
    assert_eq!(clean_stats.get("staleFiles").and_then(JsonVal::as_usize), Some(0));
    assert_eq!(clean_stats.get("builtAt").and_then(JsonVal::as_u64), Some(built_at));

    // 3. Modify src/b.ts (size change), add src/d.ts, delete src/c.ts -> 3 stale files.
    ws.write("src/b.ts", "export const b = 99999;\nexport const extra = 1;\n");
    ws.write("src/d.ts", "export const d = 123;\n");
    fs::remove_file(ws.path().join("src/c.ts")).expect("remove src/c.ts");

    let persisted_val =
        parse_json(&fs::read_to_string(ws.path().join(GRAPH_REL_PATH)).unwrap()).unwrap();
    let persisted_graph = CodeGraph::from_json_val(&persisted_val).unwrap();
    let report = check_staleness(ws.path(), &persisted_graph, WalkLimits::default())
        .expect("check_staleness");
    assert!(report.stale);
    assert_eq!(report.added, 1);
    assert_eq!(report.modified, 1);
    assert_eq!(report.removed, 1);
    assert_eq!(report.stale_files, 3);

    let (stale_stats, _) = parse_cli_json(&["stats", "--json", "--root", root]);
    assert_eq!(stale_stats.get("stale").and_then(JsonVal::as_bool), Some(true));
    assert_eq!(stale_stats.get("staleFiles").and_then(JsonVal::as_usize), Some(3));

    // 4. --refresh incrementally updates and persists .crew/graph.json.
    let (refreshed_stats, _) =
        parse_cli_json(&["stats", "--json", "--refresh", "--root", root]);
    assert_eq!(refreshed_stats.get("stale").and_then(JsonVal::as_bool), Some(false));
    assert_eq!(refreshed_stats.get("staleFiles").and_then(JsonVal::as_usize), Some(0));
    assert_eq!(refreshed_stats.get("nodeCount").and_then(JsonVal::as_usize), Some(3));

    // Subsequent non-refresh query is now fresh.
    let (post_refresh_stats, _) = parse_cli_json(&["stats", "--json", "--root", root]);
    assert_eq!(post_refresh_stats.get("stale").and_then(JsonVal::as_bool), Some(false));
    assert_eq!(post_refresh_stats.get("staleFiles").and_then(JsonVal::as_usize), Some(0));

    // 5. --refresh with --respect-owner when crew-flashmob owns the graph refreshes in memory
    //    without overwriting persisted .crew/graph.json.
    let cfg_dir = TempWorkspace::new("refresh-owner-cfg");
    fs::write(
        cfg_dir.path().join("graph-owner.json"),
        "{\"schemaVersion\":1,\"owner\":\"crew-flashmob\"}\n",
    )
    .unwrap();
    let fm_build = Command::new(bin_path())
        .env("CREW_CONFIG_DIR", cfg_dir.path())
        .args(["build", "--json", "--owner", "crew-flashmob", "--root", root])
        .output()
        .expect("flashmob build");
    assert!(fm_build.status.success());

    // Add a new file so disk graph is stale.
    ws.write("src/e.ts", "export const e = 5;\n");

    let solo_refresh = Command::new(bin_path())
        .env("CREW_CONFIG_DIR", cfg_dir.path())
        .args([
            "stats",
            "--json",
            "--refresh",
            "--owner",
            "neckbeard",
            "--respect-owner",
            "--root",
            root,
        ])
        .output()
        .expect("solo refresh with respect-owner");
    assert!(solo_refresh.status.success());
    let solo_json = parse_json(&String::from_utf8_lossy(&solo_refresh.stdout)).unwrap();
    assert_eq!(solo_json.get("stale").and_then(JsonVal::as_bool), Some(false));
    assert_eq!(solo_json.get("staleFiles").and_then(JsonVal::as_usize), Some(0));
    assert_eq!(
        solo_json.get("nodeCount").and_then(JsonVal::as_usize),
        Some(4),
        "in-memory refresh should see the newly added src/e.ts"
    );

    // Persisted .crew/graph.json remains owned by crew-flashmob and still has 3 nodes.
    let disk_graph =
        parse_json(&fs::read_to_string(ws.path().join(GRAPH_REL_PATH)).unwrap()).unwrap();
    assert_eq!(
        disk_graph.get("owner").and_then(JsonVal::as_str),
        Some("crew-flashmob")
    );
    assert_eq!(
        disk_graph
            .get("nodes")
            .and_then(JsonVal::as_arr)
            .map(<[JsonVal]>::len),
        Some(3),
        "persisted graph must not be overwritten when --respect-owner yields to crew-flashmob"
    );
}

#[test]
fn test_file_classification_and_test_filters() {
    // Multi-language is_test_path unit matrix
    let expected_tests = [
        "tests/integration.rs",
        "src/parser_test.rs",
        "src/__tests__/app.tsx",
        "src/app.test.ts",
        "src/app.spec.js",
        "pkg/auth_test.go",
        "tests/test_api.py",
        "pkg/test_helpers.py",
        "src/test/java/com/acme/AppTest.java",
        "src/main/java/com/acme/AppTest.java",
        "spec/user_spec.rb",
        "lib/order_spec.rb",
        "Services/BillingTests.cs",
        "src/EngineSpec.scala",
    ];
    for p in expected_tests {
        assert!(is_test_path(p), "expected is_test_path({p:?}) == true");
    }

    let expected_prod = [
        "src/lib.rs",
        "src/app.ts",
        "pkg/auth.go",
        "pkg/utils.py",
        "src/main/java/com/acme/App.java",
        "lib/user.rb",
        "Services/BillingService.cs",
        "src/Engine.scala",
        "src/contest.rs",
        "src/attestation.ts",
    ];
    for p in expected_prod {
        assert!(!is_test_path(p), "expected is_test_path({p:?}) == false");
    }

    // Integration test for --tests-only, --exclude-tests, and mutual-exclusion usage error
    let ws = TempWorkspace::new("test-filters");
    ws.write("src/core.ts", "export const coreVal = 1;\n");
    ws.write(
        "src/service.ts",
        "import { coreVal } from './core';\nexport const svc = coreVal + 1;\n",
    );
    ws.write(
        "tests/core.test.ts",
        "import { coreVal } from '../src/core';\nexport const t1 = coreVal;\n",
    );
    ws.write(
        "src/service.spec.ts",
        "import { coreVal } from './core';\nexport const t2 = coreVal;\n",
    );

    let root = ws.path().to_str().unwrap();
    let _ = parse_cli_json(&["build", "--json", "--root", root]);

    let (all_rdeps, _) = parse_cli_json(&["rdeps", "src/core.ts", "--json", "--root", root]);
    assert_eq!(all_rdeps.get("count").and_then(JsonVal::as_usize), Some(3));
    let dep_items = all_rdeps
        .get("dependents")
        .and_then(JsonVal::as_arr)
        .unwrap();
    for item in dep_items {
        let f = item.get("file").and_then(JsonVal::as_str).unwrap();
        let is_t = item.get("isTest").and_then(JsonVal::as_bool).unwrap();
        assert_eq!(is_t, is_test_path(f));
    }

    let (only_tests, _) = parse_cli_json(&[
        "rdeps",
        "src/core.ts",
        "--tests-only",
        "--json",
        "--root",
        root,
    ]);
    let test_files: Vec<&str> = only_tests
        .get("dependents")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .iter()
        .filter_map(|v| v.get("file").and_then(JsonVal::as_str))
        .collect();
    assert_eq!(test_files, vec!["src/service.spec.ts", "tests/core.test.ts"]);

    let (no_tests, _) = parse_cli_json(&[
        "rdeps",
        "src/core.ts",
        "--exclude-tests",
        "--json",
        "--root",
        root,
    ]);
    let prod_files: Vec<&str> = no_tests
        .get("dependents")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .iter()
        .filter_map(|v| v.get("file").and_then(JsonVal::as_str))
        .collect();
    assert_eq!(prod_files, vec!["src/service.ts"]);

    // Mutual exclusion rejected as CliError::Usage (exit code 2)
    assert!(matches!(
        parse_cli_args(["stats", "--tests-only", "--exclude-tests"]),
        Err(CliError::Usage(_))
    ));
    let conflict_out = run_cli(&[
        "stats",
        "--tests-only",
        "--exclude-tests",
        "--json",
        "--root",
        root,
    ]);
    assert_eq!(conflict_out.status.code(), Some(2));
    let conflict_json =
        parse_json(String::from_utf8_lossy(&conflict_out.stdout).trim()).unwrap();
    assert_eq!(conflict_json.get("ok").and_then(JsonVal::as_bool), Some(false));
    assert_eq!(
        conflict_json
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonVal::as_str),
        Some("usage")
    );
}

#[test]
fn query_filters_direction_lang_prefix_and_offset_pagination() {
    let ws = TempWorkspace::new("query-filters");
    ws.write("src/core/leaf1.ts", "export const l1 = 1;\n");
    ws.write("src/core/leaf2.ts", "export const l2 = 2;\n");
    ws.write("src/core/leaf3.ts", "export const l3 = 3;\n");
    ws.write(
        "src/core/mid.ts",
        "import { l1 } from './leaf1';\nimport { l2 } from './leaf2';\nimport { l3 } from './leaf3';\nexport const mid = l1 + l2 + l3;\n",
    );
    ws.write(
        "src/web/a.ts",
        "import { mid } from '../core/mid';\nexport const a = mid;\n",
    );
    ws.write(
        "src/web/b.ts",
        "import { mid } from '../core/mid';\nexport const b = mid;\n",
    );
    ws.write(
        "src/core/caller.ts",
        "import { mid } from './mid';\nexport const c = mid;\n",
    );
    ws.write("crates/engine/lib.rs", "mod helper;\npub fn boot() { helper::run(); }\n");
    ws.write("crates/engine/helper.rs", "pub fn run() {}\n");

    let root = ws.path().to_str().unwrap();
    let _ = parse_cli_json(&["build", "--json", "--root", root]);

    // 1. blast-radius --direction upstream vs downstream
    let (up_only, _) = parse_cli_json(&[
        "blast-radius",
        "src/core/mid.ts",
        "--direction",
        "upstream",
        "--json",
        "--root",
        root,
    ]);
    assert_eq!(
        up_only.get("direction").and_then(JsonVal::as_str),
        Some("upstream")
    );
    assert_eq!(up_only.get("upstreamCount").and_then(JsonVal::as_usize), Some(3));
    assert_eq!(up_only.get("downstreamCount").and_then(JsonVal::as_usize), Some(0));

    let (down_only, _) = parse_cli_json(&[
        "blast-radius",
        "src/core/mid.ts",
        "--direction",
        "downstream",
        "--json",
        "--root",
        root,
    ]);
    assert_eq!(
        down_only.get("direction").and_then(JsonVal::as_str),
        Some("downstream")
    );
    assert_eq!(down_only.get("upstreamCount").and_then(JsonVal::as_usize), Some(0));
    assert_eq!(down_only.get("downstreamCount").and_then(JsonVal::as_usize), Some(3));

    // 2. --lang filtering on stats hotspots
    let (rust_stats, _) =
        parse_cli_json(&["stats", "--lang", "rust", "--json", "--root", root]);
    let rust_hotspots: Vec<&str> = rust_stats
        .get("hotspots")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .iter()
        .filter_map(|v| v.get("file").and_then(JsonVal::as_str))
        .collect();
    assert_eq!(
        rust_hotspots,
        vec!["crates/engine/helper.rs", "crates/engine/lib.rs"]
    );

    // 3. --prefix filtering on rdeps and blast-radius
    let (web_rdeps, _) = parse_cli_json(&[
        "rdeps",
        "src/core/mid.ts",
        "--prefix",
        "src/web",
        "--json",
        "--root",
        root,
    ]);
    let web_files: Vec<&str> = web_rdeps
        .get("dependents")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .iter()
        .filter_map(|v| v.get("file").and_then(JsonVal::as_str))
        .collect();
    assert_eq!(web_files, vec!["src/web/a.ts", "src/web/b.ts"]);

    // 4. --offset + --top pagination across deps, rdeps, blast-radius, stats
    let (deps_page, _) = parse_cli_json(&[
        "deps",
        "src/core/mid.ts",
        "--offset",
        "1",
        "--top",
        "1",
        "--json",
        "--root",
        root,
    ]);
    assert_eq!(deps_page.get("offset").and_then(JsonVal::as_usize), Some(1));
    let deps_page_files: Vec<&str> = deps_page
        .get("dependencies")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .iter()
        .filter_map(|v| v.get("file").and_then(JsonVal::as_str))
        .collect();
    assert_eq!(deps_page_files, vec!["src/core/leaf2.ts"]);

    let (rdeps_page, _) = parse_cli_json(&[
        "rdeps",
        "src/core/mid.ts",
        "--offset",
        "2",
        "--json",
        "--root",
        root,
    ]);
    assert_eq!(rdeps_page.get("offset").and_then(JsonVal::as_usize), Some(2));
    let rdeps_page_files: Vec<&str> = rdeps_page
        .get("dependents")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .iter()
        .filter_map(|v| v.get("file").and_then(JsonVal::as_str))
        .collect();
    assert_eq!(rdeps_page_files, vec!["src/web/b.ts"]);

    let (br_page, _) = parse_cli_json(&[
        "blast-radius",
        "src/core/mid.ts",
        "--direction",
        "downstream",
        "--offset",
        "1",
        "--top",
        "1",
        "--json",
        "--root",
        root,
    ]);
    assert_eq!(br_page.get("offset").and_then(JsonVal::as_usize), Some(1));
    let br_down_files: Vec<&str> = br_page
        .get("downstream")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .iter()
        .filter_map(|v| v.get("file").and_then(JsonVal::as_str))
        .collect();
    assert_eq!(br_down_files, vec!["src/core/leaf2.ts"]);

    let (stats_page0, _) = parse_cli_json(&[
        "stats",
        "--lang",
        "typescript",
        "--top",
        "2",
        "--json",
        "--root",
        root,
    ]);
    let (stats_page1, _) = parse_cli_json(&[
        "stats",
        "--lang",
        "typescript",
        "--offset",
        "1",
        "--top",
        "1",
        "--json",
        "--root",
        root,
    ]);
    assert_eq!(stats_page1.get("offset").and_then(JsonVal::as_usize), Some(1));
    let page0_second = stats_page0
        .get("hotspots")
        .and_then(JsonVal::as_arr)
        .unwrap()[1]
        .get("file")
        .and_then(JsonVal::as_str)
        .unwrap();
    let page1_first = stats_page1
        .get("hotspots")
        .and_then(JsonVal::as_arr)
        .unwrap()[0]
        .get("file")
        .and_then(JsonVal::as_str)
        .unwrap();
    assert_eq!(page0_second, page1_first);
}

#[test]
fn structured_json_error_envelopes_are_valid_and_bounded() {
    let ws = TempWorkspace::new("json-errors");
    ws.write("src/main.rs", "fn main() {}\n");
    let root = ws.path().to_str().unwrap();

    let assert_json_err = |args: &[&str], expected_exit: i32, expected_code: &str| {
        let out = run_cli(args);
        assert_eq!(
            out.status.code(),
            Some(expected_exit),
            "unexpected exit code for {:?}\nstdout: {}\nstderr: {}",
            args,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            out.stdout.len() <= MAX_OUTPUT_BYTES,
            "error JSON exceeded 8192 bytes"
        );
        let text = String::from_utf8(out.stdout).expect("utf-8 error stdout");
        let parsed = parse_json(text.trim()).expect("valid error JSON");
        assert_eq!(parsed.get("ok").and_then(JsonVal::as_bool), Some(false));
        assert_eq!(
            parsed.get("schema").and_then(JsonVal::as_str),
            Some(QUERY_SCHEMA)
        );
        let err_obj = parsed.get("error").expect("error object");
        assert_eq!(
            err_obj.get("code").and_then(JsonVal::as_str),
            Some(expected_code)
        );
        assert!(
            !err_obj
                .get("message")
                .and_then(JsonVal::as_str)
                .unwrap_or("")
                .is_empty()
        );
    };

    // 1. Unknown flag
    assert_json_err(&["stats", "--bogus-flag", "--json", "--root", root], 2, "usage");

    // 2. Invalid --lang value
    assert_json_err(
        &["stats", "--lang", "not-a-real-lang", "--json", "--root", root],
        2,
        "usage",
    );

    // 3. Path traversal
    assert_json_err(
        &["deps", "../outside.rs", "--json", "--root", root],
        1,
        "path_traversal",
    );

    // 4. Symlink refusal on `.crew` (Unix)
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let outside = TempWorkspace::new("json-err-outside");
        symlink(outside.path(), ws.path().join(GRAPH_DIR_NAME)).unwrap();
        assert_json_err(
            &["build", "--json", "--root", root],
            1,
            "symlink_refused",
        );
        fs::remove_file(ws.path().join(GRAPH_DIR_NAME)).unwrap();
    }

    // 5. Without --json, errors stay plain text on stderr and stdout stays empty.
    let plain_err = run_cli(&["stats", "--bogus-flag", "--root", root]);
    assert_eq!(plain_err.status.code(), Some(2));
    assert!(plain_err.stdout.is_empty());
    assert!(String::from_utf8_lossy(&plain_err.stderr).contains("unknown flag"));
}

#[test]
fn backward_compatible_deserialization_of_v1_graph_missing_built_at_and_is_test() {
    let ws = TempWorkspace::new("v1-compat");
    ws.write("src/app.ts", "export const app = 1;\n");
    ws.write("tests/app.test.ts", "import { app } from '../src/app';\nexport const t = app;\n");

    // Older v1 graph JSON omitting `builtAt` and omitting `isTest` on every node.
    let legacy_json = r#"{
  "schema": "crew.code-graph.v1",
  "version": "0.1.0",
  "owner": "crew-graph",
  "nodes": [
    {
      "id": "src/app.ts",
      "file": "src/app.ts",
      "language": "typescript",
      "sizeBytes": 22,
      "mtimeSecs": 1700000000,
      "fanIn": 1,
      "fanOut": 0,
      "instability": 0.0,
      "exports": ["app"],
      "definitions": 1
    },
    {
      "id": "tests/app.test.ts",
      "file": "tests/app.test.ts",
      "language": "typescript",
      "sizeBytes": 56,
      "mtimeSecs": 1700000000,
      "fanIn": 0,
      "fanOut": 1,
      "instability": 1.0,
      "exports": ["t"],
      "definitions": 1
    }
  ],
  "edges": [
    {
      "from": "tests/app.test.ts",
      "to": "src/app.ts",
      "relation": "imports",
      "weight": 1
    }
  ],
  "fileCache": {},
  "symbols": {},
  "stats": {
    "nodeCount": 2,
    "edgeCount": 1,
    "cycleCount": 0,
    "symbolCount": 0,
    "cacheHits": 0,
    "rescanned": 2,
    "byLanguage": { "typescript": 2 }
  }
}"#;

    let parsed_val = parse_json(legacy_json).expect("parse legacy v1 json");
    let graph = CodeGraph::from_json_val(&parsed_val).expect("deserialize legacy v1 graph");
    assert_eq!(graph.built_at, 0);
    assert!(!graph.node("src/app.ts").unwrap().is_test);
    assert!(graph.node("tests/app.test.ts").unwrap().is_test);

    // Also verify loading that legacy graph via CLI works cleanly and emits builtAt=0 and isTest.
    ws.write(GRAPH_REL_PATH, legacy_json);
    let root = ws.path().to_str().unwrap();
    let (stats_json, _) = parse_cli_json(&["stats", "--json", "--root", root]);
    assert_eq!(stats_json.get("builtAt").and_then(JsonVal::as_u64), Some(0));
    let hotspots = stats_json
        .get("hotspots")
        .and_then(JsonVal::as_arr)
        .unwrap();
    let mut is_test_by_file = BTreeMap::new();
    for h in hotspots {
        let f = h.get("file").and_then(JsonVal::as_str).unwrap().to_string();
        let t = h.get("isTest").and_then(JsonVal::as_bool).unwrap();
        is_test_by_file.insert(f, t);
    }
    assert_eq!(is_test_by_file.get("src/app.ts"), Some(&false));
    assert_eq!(is_test_by_file.get("tests/app.test.ts"), Some(&true));
}

#[test]
fn edge_symbols_and_lines_across_ts_rust_python_and_v1_compat() {
    let ws = TempWorkspace::new("phase2-edge-symbols");

    // TypeScript: multiple imports from the same target with duplicate symbols.
    ws.write(
        "ts/math.ts",
        "export function add(a: number, b: number) { return a + b; }\nexport function mul(a: number, b: number) { return a * b; }\n",
    );
    ws.write(
        "ts/app.ts",
        "import { mul, add } from './math';\nimport { add as plus } from './math';\nexport const res = add(1, mul(2, plus(3, 4)));\n",
    );

    // Rust: `mod` + `use` tree targeting the same file.
    ws.write(
        "rust/util.rs",
        "pub fn alpha() -> usize { 1 }\npub fn beta() -> usize { 2 }\n",
    );
    ws.write(
        "rust/lib.rs",
        "pub mod util;\nuse crate::util::{beta, alpha};\npub fn run() -> usize { alpha() + beta() }\n",
    );

    // Python: relative `from .helpers import ...`
    ws.write("py/pkg/__init__.py", "");
    ws.write(
        "py/pkg/helpers.py",
        "def zeta():\n    return 1\ndef eta():\n    return 2\n",
    );
    ws.write(
        "py/pkg/main.py",
        "from .helpers import zeta, eta\ndef run():\n    return zeta() + eta()\n",
    );

    let root = ws.path().to_str().unwrap();
    let (_build_json, _) = parse_cli_json(&["build", "--json", "--root", root]);

    let graph_text = fs::read_to_string(ws.path().join(GRAPH_REL_PATH)).expect("read graph.json");
    let graph_val = parse_json(&graph_text).expect("parse graph.json");
    let graph = CodeGraph::from_json_val(&graph_val).expect("load CodeGraph");

    let find_edge = |from: &str, to: &str| {
        graph
            .edges
            .iter()
            .find(|e| e.from == from && e.to == to)
            .unwrap_or_else(|| panic!("expected edge {from} -> {to}"))
    };

    // TypeScript edge
    let ts_edge = find_edge("ts/app.ts", "ts/math.ts");
    assert_eq!(ts_edge.symbols, vec!["add", "mul"]);
    assert_eq!(ts_edge.lines, vec![1, 2]);

    // Rust edge
    let rs_edge = find_edge("rust/lib.rs", "rust/util.rs");
    assert!(
        rs_edge.symbols.contains(&"alpha".to_string())
            && rs_edge.symbols.contains(&"beta".to_string()),
        "expected Rust edge symbols to include alpha & beta, got {:?}",
        rs_edge.symbols
    );
    assert!(
        rs_edge.lines.contains(&1) && rs_edge.lines.contains(&2),
        "expected Rust edge lines to include 1 & 2, got {:?}",
        rs_edge.lines
    );

    // Python edge
    let py_edge = find_edge("py/pkg/main.py", "py/pkg/helpers.py");
    assert_eq!(py_edge.symbols, vec!["eta", "zeta"]);
    assert_eq!(py_edge.lines, vec![1]);

    // Verify CLI `deps` and `rdeps` expose `"symbols"` and `"lines"` on edge entries.
    let (deps_json, _) = parse_cli_json(&["deps", "ts/app.ts", "--json", "--root", root]);
    assert_eq!(
        deps_json.get("target").and_then(JsonVal::as_str),
        Some("ts/app.ts")
    );
    let dep_entry = &deps_json
        .get("dependencies")
        .and_then(JsonVal::as_arr)
        .unwrap()[0];
    assert_eq!(
        dep_entry.get("file").and_then(JsonVal::as_str),
        Some("ts/math.ts")
    );
    let dep_syms: Vec<&str> = dep_entry
        .get("symbols")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .iter()
        .filter_map(JsonVal::as_str)
        .collect();
    assert_eq!(dep_syms, vec!["add", "mul"]);
    let dep_lines: Vec<usize> = dep_entry
        .get("lines")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .iter()
        .filter_map(JsonVal::as_usize)
        .collect();
    assert_eq!(dep_lines, vec![1, 2]);

    let (rdeps_json, _) = parse_cli_json(&["rdeps", "py/pkg/helpers.py", "--json", "--root", root]);
    let rdep_entry = &rdeps_json
        .get("dependents")
        .and_then(JsonVal::as_arr)
        .unwrap()[0];
    assert_eq!(
        rdep_entry.get("file").and_then(JsonVal::as_str),
        Some("py/pkg/main.py")
    );
    let rdep_syms: Vec<&str> = rdep_entry
        .get("symbols")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .iter()
        .filter_map(JsonVal::as_str)
        .collect();
    assert_eq!(rdep_syms, vec!["eta", "zeta"]);

    // Verify backward-compatible load of legacy v1 graph.json omitting edge `symbols` and `lines`.
    let legacy_ws = TempWorkspace::new("phase2-legacy-v1-edges");
    legacy_ws.write("src/a.ts", "import { b } from './b';\n");
    legacy_ws.write("src/b.ts", "export const b = 1;\n");
    let legacy_json = r#"{
  "schema": "crew.code-graph.v1",
  "version": "0.1.0",
  "owner": "crew-graph",
  "nodes": [
    {
      "id": "src/a.ts",
      "file": "src/a.ts",
      "language": "typescript",
      "sizeBytes": 25,
      "mtimeSecs": 1700000000,
      "fanIn": 0,
      "fanOut": 1,
      "instability": 1.0,
      "exports": [],
      "definitions": 0
    },
    {
      "id": "src/b.ts",
      "file": "src/b.ts",
      "language": "typescript",
      "sizeBytes": 20,
      "mtimeSecs": 1700000000,
      "fanIn": 1,
      "fanOut": 0,
      "instability": 0.0,
      "exports": ["b"],
      "definitions": 1
    }
  ],
  "edges": [
    {
      "from": "src/a.ts",
      "to": "src/b.ts",
      "relation": "imports",
      "weight": 1
    }
  ],
  "fileCache": {},
  "symbols": {},
  "stats": {
    "nodeCount": 2,
    "edgeCount": 1,
    "cycleCount": 0,
    "symbolCount": 0,
    "cacheHits": 0,
    "rescanned": 2,
    "byLanguage": { "typescript": 2 }
  }
}"#;
    let legacy_parsed = parse_json(legacy_json).expect("parse legacy json");
    let legacy_graph = CodeGraph::from_json_val(&legacy_parsed).expect("load legacy graph");
    assert_eq!(legacy_graph.edges.len(), 1);
    assert!(legacy_graph.edges[0].symbols.is_empty());
    assert!(legacy_graph.edges[0].lines.is_empty());

    legacy_ws.write(GRAPH_REL_PATH, legacy_json);
    let legacy_root = legacy_ws.path().to_str().unwrap();
    let (legacy_deps, _) = parse_cli_json(&["deps", "src/a.ts", "--json", "--root", legacy_root]);
    let legacy_dep = &legacy_deps
        .get("dependencies")
        .and_then(JsonVal::as_arr)
        .unwrap()[0];
    assert_eq!(
        legacy_dep
            .get("symbols")
            .and_then(JsonVal::as_arr)
            .unwrap()
            .len(),
        0
    );
    assert_eq!(
        legacy_dep
            .get("lines")
            .and_then(JsonVal::as_arr)
            .unwrap()
            .len(),
        0
    );
}

#[test]
fn multi_file_deps_rdeps_blast_radius_positional_and_stdin() {
    let ws = TempWorkspace::new("phase2-multi-file");
    // Graph topology:
    //   leaf -> top_a -> mid_a -> base
    //                \-> mid_b -> base
    //           top_b -> mid_b
    ws.write("src/base.ts", "export const BASE = 1;\n");
    ws.write(
        "src/mid_a.ts",
        "import { BASE } from './base';\nexport const MID_A = BASE + 1;\n",
    );
    ws.write(
        "src/mid_b.ts",
        "import { BASE } from './base';\nexport const MID_B = BASE + 2;\n",
    );
    ws.write(
        "src/top_a.ts",
        "import { MID_A } from './mid_a';\nimport { MID_B } from './mid_b';\nexport const TOP_A = MID_A + MID_B;\n",
    );
    ws.write(
        "src/top_b.ts",
        "import { MID_B } from './mid_b';\nexport const TOP_B = MID_B;\n",
    );
    ws.write(
        "src/leaf.ts",
        "import { TOP_A } from './top_a';\nexport const LEAF = TOP_A;\n",
    );

    let root = ws.path().to_str().unwrap();
    let _ = parse_cli_json(&["build", "--json", "--root", root]);

    // 1. Single-file backward compatibility keeps `"target"` and omits `"targets"`.
    let (single_deps, _) = parse_cli_json(&["deps", "src/top_a.ts", "--json", "--root", root]);
    assert_eq!(
        single_deps.get("target").and_then(JsonVal::as_str),
        Some("src/top_a.ts")
    );
    assert!(single_deps.get("targets").is_none());

    // 2. Positional multi-file `deps`: union deduplication + aggregated weight.
    let (multi_deps, _) = parse_cli_json(&[
        "deps",
        "src/top_a.ts",
        "src/top_b.ts",
        "--json",
        "--root",
        root,
    ]);
    assert!(multi_deps.get("target").is_none());
    let targets: Vec<&str> = multi_deps
        .get("targets")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .iter()
        .filter_map(JsonVal::as_str)
        .collect();
    assert_eq!(targets, vec!["src/top_a.ts", "src/top_b.ts"]);
    let deps_arr = multi_deps
        .get("dependencies")
        .and_then(JsonVal::as_arr)
        .unwrap();
    let dep_files: Vec<&str> = deps_arr
        .iter()
        .filter_map(|v| v.get("file").and_then(JsonVal::as_str))
        .collect();
    assert_eq!(dep_files, vec!["src/mid_a.ts", "src/mid_b.ts"]);
    let mid_b_dep = deps_arr
        .iter()
        .find(|v| v.get("file").and_then(JsonVal::as_str) == Some("src/mid_b.ts"))
        .unwrap();
    assert_eq!(mid_b_dep.get("weight").and_then(JsonVal::as_usize), Some(2));

    // 3. Positional multi-file `rdeps`: union deduplication.
    let (multi_rdeps, _) = parse_cli_json(&[
        "rdeps",
        "src/mid_a.ts",
        "src/mid_b.ts",
        "--json",
        "--root",
        root,
    ]);
    let rdep_files: Vec<&str> = multi_rdeps
        .get("dependents")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .iter()
        .filter_map(|v| v.get("file").and_then(JsonVal::as_str))
        .collect();
    assert_eq!(rdep_files, vec!["src/top_a.ts", "src/top_b.ts"]);

    // 4. Multi-file `blast-radius`: union deduplication, min hop distances, and `via` chain.
    let (multi_blast, _) = parse_cli_json(&[
        "blast-radius",
        "src/mid_a.ts",
        "src/top_b.ts",
        "--depth",
        "3",
        "--json",
        "--root",
        root,
    ]);
    let upstream: BTreeMap<String, (usize, String)> = multi_blast
        .get("upstream")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .iter()
        .map(|h| {
            (
                h.get("file").and_then(JsonVal::as_str).unwrap().to_string(),
                (
                    h.get("hop").and_then(JsonVal::as_usize).unwrap(),
                    h.get("via").and_then(JsonVal::as_str).unwrap().to_string(),
                ),
            )
        })
        .collect();
    assert_eq!(
        upstream.get("src/top_a.ts"),
        Some(&(1, "src/mid_a.ts".to_string()))
    );
    assert_eq!(
        upstream.get("src/leaf.ts"),
        Some(&(2, "src/top_a.ts".to_string()))
    );

    let downstream: BTreeMap<String, (usize, String)> = multi_blast
        .get("downstream")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .iter()
        .map(|h| {
            (
                h.get("file").and_then(JsonVal::as_str).unwrap().to_string(),
                (
                    h.get("hop").and_then(JsonVal::as_usize).unwrap(),
                    h.get("via").and_then(JsonVal::as_str).unwrap().to_string(),
                ),
            )
        })
        .collect();
    // `base.ts` is hop 1 from `mid_a.ts` (min distance beats hop 2 via `top_b -> mid_b -> base`).
    assert_eq!(
        downstream.get("src/base.ts"),
        Some(&(1, "src/mid_a.ts".to_string()))
    );
    assert_eq!(
        downstream.get("src/mid_b.ts"),
        Some(&(1, "src/top_b.ts".to_string()))
    );

    // 5. `--stdin` parsing for `deps`, `rdeps`, and `blast-radius` (with blank lines & duplicates).
    let (stdin_deps, _) = parse_cli_json_with_stdin(
        &["deps", "--stdin", "--json", "--root", root],
        b"\n  src/top_a.ts \nsrc/top_b.ts\nsrc/top_a.ts\n\n",
    );
    let stdin_dep_files: Vec<&str> = stdin_deps
        .get("dependencies")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .iter()
        .filter_map(|v| v.get("file").and_then(JsonVal::as_str))
        .collect();
    assert_eq!(stdin_dep_files, vec!["src/mid_a.ts", "src/mid_b.ts"]);

    let (stdin_rdeps, _) = parse_cli_json_with_stdin(
        &["rdeps", "--stdin", "--json", "--root", root],
        b"src/mid_a.ts\nsrc/mid_b.ts\n",
    );
    let stdin_rdep_files: Vec<&str> = stdin_rdeps
        .get("dependents")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .iter()
        .filter_map(|v| v.get("file").and_then(JsonVal::as_str))
        .collect();
    assert_eq!(stdin_rdep_files, vec!["src/top_a.ts", "src/top_b.ts"]);

    let (stdin_blast, _) = parse_cli_json_with_stdin(
        &["blast-radius", "--stdin", "--depth", "3", "--json", "--root", root],
        b"src/mid_a.ts\nsrc/top_b.ts\n",
    );
    assert_eq!(
        stdin_blast.get("impactedCount").and_then(JsonVal::as_usize),
        multi_blast.get("impactedCount").and_then(JsonVal::as_usize)
    );

    // 6. Bounded reader rejects payloads exceeding `max_bytes`.
    let oversized = vec![b'a'; 64];
    let err = read_paths_from_reader(&oversized[..], 32).expect_err("should reject oversized stdin");
    assert!(matches!(err, CliError::Usage(_)));
}

#[test]
fn path_subcommand_direct_multihop_disconnected_and_cyclic() {
    let ws = TempWorkspace::new("phase2-path");
    // Diamond: a -> b -> d and a -> c -> d
    ws.write("src/d.ts", "export const D = 4;\n");
    ws.write(
        "src/b.ts",
        "import { D } from './d';\nexport const B = D + 1;\n",
    );
    ws.write(
        "src/c.ts",
        "import { D } from './d';\nexport const C = D + 2;\n",
    );
    ws.write(
        "src/a.ts",
        "import { B } from './b';\nimport { C } from './c';\nexport const A = B + C;\n",
    );

    // Cycle: cyc1 <-> cyc2 -> cyc3
    ws.write("src/cyc3.ts", "export const C3 = 3;\n");
    ws.write(
        "src/cyc1.ts",
        "import { C2 } from './cyc2';\nexport const C1 = C2;\n",
    );
    ws.write(
        "src/cyc2.ts",
        "import { C1 } from './cyc1';\nimport { C3 } from './cyc3';\nexport const C2 = C1 + C3;\n",
    );

    // Disconnected node
    ws.write("src/isolated.ts", "export const ISO = 0;\n");

    let root = ws.path().to_str().unwrap();
    let _ = parse_cli_json(&["build", "--json", "--root", root]);

    // 1. Direct edge
    let (direct, _) = parse_cli_json(&["path", "src/a.ts", "src/b.ts", "--json", "--root", root]);
    assert_eq!(direct.get("found").and_then(JsonVal::as_bool), Some(true));
    assert_eq!(direct.get("hopCount").and_then(JsonVal::as_usize), Some(1));
    let direct_path: Vec<&str> = direct
        .get("path")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .iter()
        .filter_map(JsonVal::as_str)
        .collect();
    assert_eq!(direct_path, vec!["src/a.ts", "src/b.ts"]);
    let steps = direct.get("steps").and_then(JsonVal::as_arr).unwrap();
    assert_eq!(steps.len(), 1);
    assert_eq!(steps[0].get("from").and_then(JsonVal::as_str), Some("src/a.ts"));
    assert_eq!(steps[0].get("to").and_then(JsonVal::as_str), Some("src/b.ts"));
    let step_syms: Vec<&str> = steps[0]
        .get("symbols")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .iter()
        .filter_map(JsonVal::as_str)
        .collect();
    assert_eq!(step_syms, vec!["B"]);

    // 2. Multi-hop chain with `--top 5` returning both shortest diamond paths
    let (diamond, _) = parse_cli_json(&[
        "path",
        "src/a.ts",
        "src/d.ts",
        "--top",
        "5",
        "--json",
        "--root",
        root,
    ]);
    assert_eq!(diamond.get("found").and_then(JsonVal::as_bool), Some(true));
    assert_eq!(diamond.get("hopCount").and_then(JsonVal::as_usize), Some(2));
    assert_eq!(diamond.get("pathCount").and_then(JsonVal::as_usize), Some(2));
    let all_paths: Vec<Vec<&str>> = diamond
        .get("paths")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .iter()
        .map(|p| {
            p.get("path")
                .and_then(JsonVal::as_arr)
                .unwrap()
                .iter()
                .filter_map(JsonVal::as_str)
                .collect()
        })
        .collect();
    assert_eq!(
        all_paths,
        vec![
            vec!["src/a.ts", "src/b.ts", "src/d.ts"],
            vec!["src/a.ts", "src/c.ts", "src/d.ts"],
        ]
    );

    // 3. Disconnected files
    let (disc, _) =
        parse_cli_json(&["path", "src/a.ts", "src/isolated.ts", "--json", "--root", root]);
    assert_eq!(disc.get("found").and_then(JsonVal::as_bool), Some(false));
    assert_eq!(disc.get("fromFound").and_then(JsonVal::as_bool), Some(true));
    assert_eq!(disc.get("toFound").and_then(JsonVal::as_bool), Some(true));
    assert_eq!(disc.get("hopCount").and_then(JsonVal::as_usize), Some(0));
    assert!(disc.get("path").and_then(JsonVal::as_arr).unwrap().is_empty());
    assert!(disc.get("steps").and_then(JsonVal::as_arr).unwrap().is_empty());

    // 4. Cyclic graph (both reachable and unreachable targets terminate cleanly)
    let (cyc_hit, _) =
        parse_cli_json(&["path", "src/cyc1.ts", "src/cyc3.ts", "--json", "--root", root]);
    assert_eq!(cyc_hit.get("found").and_then(JsonVal::as_bool), Some(true));
    assert_eq!(cyc_hit.get("hopCount").and_then(JsonVal::as_usize), Some(2));
    let cyc_chain: Vec<&str> = cyc_hit
        .get("path")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .iter()
        .filter_map(JsonVal::as_str)
        .collect();
    assert_eq!(cyc_chain, vec!["src/cyc1.ts", "src/cyc2.ts", "src/cyc3.ts"]);

    let (cyc_miss, _) = parse_cli_json(&[
        "path",
        "src/cyc1.ts",
        "src/isolated.ts",
        "--json",
        "--root",
        root,
    ]);
    assert_eq!(cyc_miss.get("found").and_then(JsonVal::as_bool), Some(false));

    // 5. Human summary mode
    let human = run_cli(&["path", "src/a.ts", "src/d.ts", "--root", root]);
    assert!(human.status.success());
    let human_stdout = String::from_utf8_lossy(&human.stdout);
    assert!(human_stdout.contains("path (src/a.ts -> src/d.ts): 2 hops"));
}

#[test]
fn outline_subcommand_existing_missing_and_traversal() {
    let ws = TempWorkspace::new("phase2-outline");
    ws.write("src/helper.ts", "export function assist() { return 42; }\n");
    ws.write(
        "src/service.ts",
        concat!(
            "import { assist } from './helper';\n",
            "export interface ServiceConfig { retries: number; }\n",
            "function internalCheck() { return true; }\n",
            "export function runService(cfg: ServiceConfig) {\n",
            "  return internalCheck() ? assist() + cfg.retries : 0;\n",
            "}\n",
        ),
    );
    ws.write(
        "src/consumer.ts",
        "import { runService } from './service';\nexport const out = runService({ retries: 1 });\n",
    );

    let root = ws.path().to_str().unwrap();
    let _ = parse_cli_json(&["build", "--json", "--root", root]);

    // 1. Existing file outline
    let (outline, _) = parse_cli_json(&["outline", "src/service.ts", "--json", "--root", root]);
    assert_eq!(outline.get("found").and_then(JsonVal::as_bool), Some(true));
    assert_eq!(
        outline.get("file").and_then(JsonVal::as_str),
        Some("src/service.ts")
    );
    assert_eq!(
        outline.get("language").and_then(JsonVal::as_str),
        Some("typescript")
    );
    assert_eq!(outline.get("isTest").and_then(JsonVal::as_bool), Some(false));
    assert_eq!(outline.get("fanIn").and_then(JsonVal::as_usize), Some(1));
    assert_eq!(outline.get("fanOut").and_then(JsonVal::as_usize), Some(1));
    assert!(outline.get("instability").and_then(JsonVal::as_f64).is_some());

    let exports: BTreeSet<&str> = outline
        .get("exports")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .iter()
        .filter_map(JsonVal::as_str)
        .collect();
    assert!(exports.contains("runService"));
    assert!(exports.contains("ServiceConfig"));

    let defs = outline.get("definitions").and_then(JsonVal::as_arr).unwrap();
    let def_names: BTreeSet<&str> = defs
        .iter()
        .filter_map(|d| d.get("name").and_then(JsonVal::as_str))
        .collect();
    assert!(def_names.contains("ServiceConfig"));
    assert!(def_names.contains("internalCheck"));
    assert!(def_names.contains("runService"));
    let run_def = defs
        .iter()
        .find(|d| d.get("name").and_then(JsonVal::as_str) == Some("runService"))
        .unwrap();
    assert_eq!(run_def.get("exported").and_then(JsonVal::as_bool), Some(true));
    assert!(run_def.get("line").and_then(JsonVal::as_usize).unwrap() >= 1);
    assert!(run_def.get("kind").and_then(JsonVal::as_str).is_some());

    let imports = outline.get("imports").and_then(JsonVal::as_arr).unwrap();
    assert_eq!(imports.len(), 1);
    assert_eq!(
        imports[0].get("raw").and_then(JsonVal::as_str),
        Some("./helper")
    );
    assert_eq!(
        imports[0].get("resolved").and_then(JsonVal::as_str),
        Some("src/helper.ts")
    );
    let imp_syms: Vec<&str> = imports[0]
        .get("symbols")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .iter()
        .filter_map(JsonVal::as_str)
        .collect();
    assert_eq!(imp_syms, vec!["assist"]);

    // 2. Missing file returns `found: false`
    let (missing, _) =
        parse_cli_json(&["outline", "src/does_not_exist.ts", "--json", "--root", root]);
    assert_eq!(missing.get("found").and_then(JsonVal::as_bool), Some(false));
    assert_eq!(
        missing.get("file").and_then(JsonVal::as_str),
        Some("src/does_not_exist.ts")
    );
    assert_eq!(missing.get("language"), Some(&JsonVal::Null));
    assert!(missing.get("exports").and_then(JsonVal::as_arr).unwrap().is_empty());
    assert!(missing
        .get("definitions")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .is_empty());
    assert!(missing.get("imports").and_then(JsonVal::as_arr).unwrap().is_empty());

    // 3. Path traversal rejection
    let trav = run_cli(&["outline", "../escape.ts", "--json", "--root", root]);
    assert_eq!(trav.status.code(), Some(1));
    let trav_text = String::from_utf8(trav.stdout).expect("utf8 error json");
    let trav_json = parse_json(trav_text.trim()).expect("valid error json");
    assert_eq!(trav_json.get("ok").and_then(JsonVal::as_bool), Some(false));
    assert_eq!(
        trav_json
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonVal::as_str),
        Some("path_traversal")
    );

    // 4. Human summary mode
    let human = run_cli(&["outline", "src/service.ts", "--root", root]);
    assert!(human.status.success());
    let human_stdout = String::from_utf8_lossy(&human.stdout);
    assert!(human_stdout.contains("outline (src/service.ts): typescript"));
}

#[test]
fn symbol_strict_distinguishes_edge_confirmed_and_reexported_refs_from_lexical_noise() {
    let ws = TempWorkspace::new("phase3-symbol-strict");

    // Two independent modules defining `parse` and `Config`.
    ws.write(
        "src/json/parser.ts",
        concat!(
            "export interface Config { strict: boolean; }\n",
            "export function parse(raw: string, cfg?: Config) { return raw; }\n",
        ),
    );
    ws.write(
        "src/yaml/parser.ts",
        concat!(
            "export interface Config { indent: number; }\n",
            "export function parse(raw: string) { return raw; }\n",
        ),
    );

    // Barrel re-exporter (1-hop re-export of `parse` and `Config`).
    ws.write(
        "src/json/barrel.ts",
        "export { parse, type Config } from './parser';\n",
    );

    // Direct 1-hop importer of `src/yaml/parser.ts`.
    ws.write(
        "src/services/direct.ts",
        "import { parse } from '../yaml/parser';\nexport function loadYaml(s: string) { return parse(s); }\n",
    );

    // 2-hop caller reaching `src/json/parser.ts` via `src/json/barrel.ts`.
    ws.write(
        "src/services/via_barrel.ts",
        "import { parse, type Config } from '../json/barrel';\nexport function loadJson(s: string, c: Config) { return parse(s, c); }\n",
    );

    // Unrelated file with a non-parser dependency edge that happens to use `JSON.parse` and `Config` lexically.
    ws.write("src/unrelated/helper.ts", "export const TAG = 'ok';\n");
    ws.write(
        "src/unrelated/noise.ts",
        concat!(
            "import { TAG } from './helper';\n",
            "export function decodeNative(s: string) {\n",
            "  const meta = { Config: TAG };\n",
            "  return JSON.parse(s) || meta.Config;\n",
            "}\n",
        ),
    );

    let graph = build_and_persist(ws.path(), BuildOptions::default()).expect("build graph");
    let parse_refs = graph.classify_symbol_references("parse");
    assert_eq!(
        parse_refs.confirmed,
        vec![
            "src/json/barrel.ts",
            "src/services/direct.ts",
            "src/services/via_barrel.ts",
        ]
    );
    assert_eq!(parse_refs.lexical, vec!["src/unrelated/noise.ts"]);

    let root = ws.path().to_str().unwrap();

    // 1. Default `symbol parse --json` keeps all references in `referencedIn` while exposing both lists.
    let (default_sym, _) = parse_cli_json(&["symbol", "parse", "--json", "--root", root]);
    assert_eq!(default_sym.get("strict").and_then(JsonVal::as_bool), Some(false));
    assert_eq!(
        default_sym.get("definitionCount").and_then(JsonVal::as_usize),
        Some(2)
    );
    let default_confirmed: Vec<&str> = default_sym
        .get("confirmedReferences")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .iter()
        .filter_map(JsonVal::as_str)
        .collect();
    let default_lexical: Vec<&str> = default_sym
        .get("lexicalReferences")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .iter()
        .filter_map(JsonVal::as_str)
        .collect();
    let default_all: Vec<&str> = default_sym
        .get("referencedIn")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .iter()
        .filter_map(JsonVal::as_str)
        .collect();
    assert_eq!(
        default_confirmed,
        vec![
            "src/json/barrel.ts",
            "src/services/direct.ts",
            "src/services/via_barrel.ts",
        ]
    );
    assert_eq!(default_lexical, vec!["src/unrelated/noise.ts"]);
    assert_eq!(
        default_all,
        vec![
            "src/json/barrel.ts",
            "src/services/direct.ts",
            "src/services/via_barrel.ts",
            "src/unrelated/noise.ts",
        ]
    );

    // 2. Strict `symbol parse --strict --json` narrows `referencedIn` to `confirmedReferences`.
    let (strict_sym, _) =
        parse_cli_json(&["symbol", "parse", "--strict", "--json", "--root", root]);
    assert_eq!(strict_sym.get("strict").and_then(JsonVal::as_bool), Some(true));
    assert_eq!(
        strict_sym.get("referenceFileCount").and_then(JsonVal::as_usize),
        Some(3)
    );
    let strict_refs: Vec<&str> = strict_sym
        .get("referencedIn")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .iter()
        .filter_map(JsonVal::as_str)
        .collect();
    assert_eq!(strict_refs, default_confirmed);

    // 3. `symbol Config --kind interface --strict --json` confirms barrel + 2-hop caller and isolates lexical noise.
    let (cfg_sym, _) = parse_cli_json(&[
        "symbol",
        "Config",
        "--kind",
        "interface",
        "--strict",
        "--json",
        "--root",
        root,
    ]);
    let cfg_refs: Vec<&str> = cfg_sym
        .get("referencedIn")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .iter()
        .filter_map(JsonVal::as_str)
        .collect();
    let cfg_lex: Vec<&str> = cfg_sym
        .get("lexicalReferences")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .iter()
        .filter_map(JsonVal::as_str)
        .collect();
    assert_eq!(
        cfg_refs,
        vec!["src/json/barrel.ts", "src/services/via_barrel.ts"]
    );
    assert_eq!(cfg_lex, vec!["src/unrelated/noise.ts"]);
}

#[test]
fn symbols_search_prefix_file_kind_exported_only_offset_and_validation() {
    let ws = TempWorkspace::new("phase3-symbols-search");
    ws.write(
        "src/config.ts",
        concat!(
            "export interface ConfigOptions { retries: number; }\n",
            "export class ConfigLoader {}\n",
            "export function parseConfig() { return 1; }\n",
            "function parseInternal() { return 2; }\n",
            "export const DEFAULT_TIMEOUT = 30;\n",
        ),
    );
    ws.write(
        "src/engine.rs",
        concat!(
            "pub struct EngineState;\n",
            "pub fn parse_engine() {}\n",
            "fn helper_private() {}\n",
        ),
    );

    let root = ws.path().to_str().unwrap();
    let _ = parse_cli_json(&["build", "--json", "--root", root]);

    let extract_names = |val: &JsonVal| -> Vec<String> {
        val.get("symbols")
            .and_then(JsonVal::as_arr)
            .unwrap()
            .iter()
            .filter_map(|s| s.get("name").and_then(JsonVal::as_str).map(String::from))
            .collect()
    };

    // 1. `--prefix parse` matches both exported and internal `parse*` symbols across TS & Rust.
    let (by_prefix, _) = parse_cli_json(&["symbols", "--prefix", "parse", "--json", "--root", root]);
    assert_eq!(
        extract_names(&by_prefix),
        vec!["parseConfig", "parseInternal", "parse_engine"]
    );

    // 2. `--prefix parse --exported-only` excludes `parseInternal`.
    let (exp_only, _) = parse_cli_json(&[
        "symbols",
        "--prefix",
        "parse",
        "--exported-only",
        "--json",
        "--root",
        root,
    ]);
    assert_eq!(
        extract_names(&exp_only),
        vec!["parseConfig", "parse_engine"]
    );

    // 3. `--file src/engine.rs` scopes to definitions in `src/engine.rs`.
    let (by_file, _) = parse_cli_json(&[
        "symbols",
        "--file",
        "./src/engine.rs",
        "--json",
        "--root",
        root,
    ]);
    assert_eq!(
        extract_names(&by_file),
        vec!["EngineState", "helper_private", "parse_engine"]
    );

    // 4. `--kind interface` and `--kind struct` filter accurately.
    let (ifaces, _) =
        parse_cli_json(&["symbols", "--kind", "interface", "--json", "--root", root]);
    assert_eq!(extract_names(&ifaces), vec!["ConfigOptions"]);

    let (structs, _) = parse_cli_json(&["symbols", "--kind", "struct", "--json", "--root", root]);
    assert_eq!(extract_names(&structs), vec!["EngineState"]);

    // 5. `--offset` + `--top` pagination over full sorted symbol list.
    let (all_syms, _) = parse_cli_json(&["symbols", "--json", "--root", root]);
    let all_names = extract_names(&all_syms);
    assert!(all_names.len() >= 5);

    let (paged, _) = parse_cli_json(&[
        "symbols",
        "--offset",
        "1",
        "--top",
        "2",
        "--json",
        "--root",
        root,
    ]);
    assert_eq!(paged.get("offset").and_then(JsonVal::as_usize), Some(1));
    assert_eq!(paged.get("truncated").and_then(JsonVal::as_bool), Some(true));
    assert_eq!(
        extract_names(&paged),
        vec![all_names[1].clone(), all_names[2].clone()]
    );

    // 6. Invalid `--kind` fails closed with structured JSON usage error (exit code 2),
    // and `--file ../escape.ts` fails closed with `path_traversal` (exit code 1).
    let bad_kind = run_cli(&["symbols", "--kind", "not_a_kind", "--json", "--root", root]);
    assert_eq!(bad_kind.status.code(), Some(2));
    let bad_json = parse_json(std::str::from_utf8(&bad_kind.stdout).unwrap().trim()).unwrap();
    assert_eq!(bad_json.get("ok").and_then(JsonVal::as_bool), Some(false));
    assert_eq!(
        bad_json
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonVal::as_str),
        Some("usage")
    );

    let bad_file = run_cli(&["symbols", "--file", "../escape.ts", "--json", "--root", root]);
    assert_eq!(bad_file.status.code(), Some(1));
    let bad_file_json =
        parse_json(std::str::from_utf8(&bad_file.stdout).unwrap().trim()).unwrap();
    assert_eq!(
        bad_file_json
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonVal::as_str),
        Some("path_traversal")
    );

    // 7. Human summary mode.
    let human = run_cli(&["symbols", "--prefix", "Config", "--root", root]);
    assert!(human.status.success());
    let human_text = String::from_utf8_lossy(&human.stdout);
    assert!(human_text.contains("symbols: 2 shown (2 matched)"));
    assert!(human_text.contains("ConfigLoader"));
}

#[test]
fn modules_rollup_level1_and_level2_weights_instability_and_module_cycles() {
    let ws = TempWorkspace::new("phase3-modules-rollup");

    // Leaf module `packages/core`
    ws.write("packages/core/db.ts", "export const DB_URL = 'sqlite://';\n");

    // `packages/auth` and `packages/billing` form a module-level cycle WITHOUT any file-level cycle:
    // - `packages/auth/login.ts` -> `packages/auth/session.ts` (internal) and `packages/billing/plan.ts`
    // - `packages/billing/checkout.ts` -> `packages/auth/token.ts` and `packages/core/db.ts`
    ws.write("packages/auth/session.ts", "export const SESSION_TTL = 60;\n");
    ws.write("packages/auth/token.ts", "export const TOKEN_KEY = 'k';\n");
    ws.write("packages/billing/plan.ts", "export const PLAN = 'pro';\n");
    ws.write(
        "packages/auth/login.ts",
        concat!(
            "import { SESSION_TTL } from './session';\n",
            "import { PLAN } from '../billing/plan';\n",
            "export function login() { return `${PLAN}:${SESSION_TTL}`; }\n",
        ),
    );
    ws.write(
        "packages/billing/checkout.ts",
        concat!(
            "import { TOKEN_KEY } from '../auth/token';\n",
            "import { DB_URL } from '../core/db';\n",
            "export function checkout() { return `${TOKEN_KEY}@${DB_URL}`; }\n",
        ),
    );

    // `packages/web` has 1 internal edge (`page -> ui`), 2 edges to `packages/auth` (weight 2),
    // and 1 edge to `packages/billing` (weight 1).
    ws.write(
        "packages/web/ui.ts",
        concat!(
            "import { login } from '../auth/login';\n",
            "import { SESSION_TTL } from '../auth/session';\n",
            "export function renderUi() { return `${login()}-${SESSION_TTL}`; }\n",
        ),
    );
    ws.write(
        "packages/web/page.ts",
        concat!(
            "import { renderUi } from './ui';\n",
            "import { checkout } from '../billing/checkout';\n",
            "export function renderPage() { return `${renderUi()}:${checkout()}`; }\n",
        ),
    );

    // Independent `scripts` Python module
    ws.write("scripts/seed.py", "def seed_data():\n    return True\n");

    let root = ws.path().to_str().unwrap();
    let _ = parse_cli_json(&["build", "--json", "--root", root]);

    // Confirm file-level graph has 0 file cycles so the module cycle is strictly architectural.
    let (file_cycles, _) = parse_cli_json(&["cycles", "--json", "--root", root]);
    assert_eq!(file_cycles.get("cycleCount").and_then(JsonVal::as_usize), Some(0));

    // 1. `--level 1` rolls all `packages/**` into `"packages"` and `scripts/**` into `"scripts"`.
    let (lvl1, _) = parse_cli_json(&["modules", "--level", "1", "--json", "--root", root]);
    assert_eq!(lvl1.get("level").and_then(JsonVal::as_usize), Some(1));
    assert_eq!(lvl1.get("moduleCount").and_then(JsonVal::as_usize), Some(2));
    assert_eq!(lvl1.get("edgeCount").and_then(JsonVal::as_usize), Some(0));
    assert_eq!(lvl1.get("cycleCount").and_then(JsonVal::as_usize), Some(0));
    let lvl1_mods = lvl1.get("modules").and_then(JsonVal::as_arr).unwrap();
    let pkg_mod = lvl1_mods
        .iter()
        .find(|m| m.get("module").and_then(JsonVal::as_str) == Some("packages"))
        .unwrap();
    assert_eq!(pkg_mod.get("fileCount").and_then(JsonVal::as_usize), Some(8));
    assert_eq!(
        pkg_mod.get("internalEdges").and_then(JsonVal::as_usize),
        Some(8)
    );
    assert_eq!(pkg_mod.get("instability").and_then(JsonVal::as_f64), Some(0.0));

    // 2. `--level 2` (also default) separates `packages/auth`, `packages/billing`, `packages/core`, `packages/web`, `scripts`.
    let (lvl2, _) = parse_cli_json(&["modules", "--level", "2", "--json", "--root", root]);
    assert_eq!(lvl2.get("level").and_then(JsonVal::as_usize), Some(2));
    assert_eq!(lvl2.get("moduleCount").and_then(JsonVal::as_usize), Some(5));

    let edge_weights: BTreeMap<(String, String), usize> = lvl2
        .get("edges")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .iter()
        .map(|e| {
            (
                (
                    e.get("from").and_then(JsonVal::as_str).unwrap().to_string(),
                    e.get("to").and_then(JsonVal::as_str).unwrap().to_string(),
                ),
                e.get("weight").and_then(JsonVal::as_usize).unwrap(),
            )
        })
        .collect();
    assert_eq!(
        edge_weights.get(&("packages/web".to_string(), "packages/auth".to_string())),
        Some(&2)
    );
    assert_eq!(
        edge_weights.get(&("packages/web".to_string(), "packages/billing".to_string())),
        Some(&1)
    );
    assert_eq!(
        edge_weights.get(&("packages/auth".to_string(), "packages/billing".to_string())),
        Some(&1)
    );
    assert_eq!(
        edge_weights.get(&("packages/billing".to_string(), "packages/auth".to_string())),
        Some(&1)
    );
    assert_eq!(
        edge_weights.get(&("packages/billing".to_string(), "packages/core".to_string())),
        Some(&1)
    );

    let mod_by_name: BTreeMap<&str, &JsonVal> = lvl2
        .get("modules")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .iter()
        .map(|m| (m.get("module").and_then(JsonVal::as_str).unwrap(), m))
        .collect();

    // `packages/web`: fanIn=0, fanOut=2 -> I = 1.0
    assert_eq!(
        mod_by_name["packages/web"].get("fanIn").and_then(JsonVal::as_usize),
        Some(0)
    );
    assert_eq!(
        mod_by_name["packages/web"].get("fanOut").and_then(JsonVal::as_usize),
        Some(2)
    );
    assert_eq!(
        mod_by_name["packages/web"].get("instability").and_then(JsonVal::as_f64),
        Some(1.0)
    );
    assert_eq!(
        mod_by_name["packages/web"]
            .get("internalEdges")
            .and_then(JsonVal::as_usize),
        Some(1)
    );

    // `packages/auth`: fanIn=2 (web, billing), fanOut=1 (billing) -> I = 0.333
    assert_eq!(
        mod_by_name["packages/auth"]
            .get("instability")
            .and_then(JsonVal::as_f64),
        Some(0.333)
    );

    // `packages/billing`: fanIn=2 (web, auth), fanOut=2 (auth, core) -> I = 0.5
    assert_eq!(
        mod_by_name["packages/billing"]
            .get("instability")
            .and_then(JsonVal::as_f64),
        Some(0.5)
    );

    // `packages/core`: fanIn=1, fanOut=0 -> I = 0.0
    assert_eq!(
        mod_by_name["packages/core"]
            .get("instability")
            .and_then(JsonVal::as_f64),
        Some(0.0)
    );

    // Module-level Tarjan SCC cycle between `packages/auth` and `packages/billing`.
    assert_eq!(lvl2.get("cycleCount").and_then(JsonVal::as_usize), Some(1));
    let mod_cycles = lvl2.get("cycles").and_then(JsonVal::as_arr).unwrap();
    let cyc_nodes: Vec<&str> = mod_cycles[0]
        .get("nodes")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .iter()
        .filter_map(JsonVal::as_str)
        .collect();
    assert_eq!(cyc_nodes, vec!["packages/auth", "packages/billing"]);

    // Human summary output
    let human = run_cli(&["modules", "--root", root]);
    assert!(human.status.success());
    let human_stdout = String::from_utf8_lossy(&human.stdout);
    assert!(human_stdout.contains("modules (level=2): 5 modules, 5 inter-module edges, 1 module cycles"));
}

#[test]
fn orphans_and_dead_exports_audit_entrypoints_tests_and_reexports() {
    let ws = TempWorkspace::new("phase3-orphans-dead-exports");

    // Known entrypoints (`fan_in == 0`, non-test)
    ws.write(
        "src/main.ts",
        concat!(
            "import { usedHelper } from './utils/math';\n",
            "export function main() { return usedHelper(1); }\n",
            "export function cliEntryOnly() { return main(); }\n",
        ),
    );
    ws.write(
        "src/index.ts",
        concat!(
            "export { reexportedFn } from './utils/reexp';\n",
            "export * from './utils/wildcard';\n",
        ),
    );
    ws.write(
        "cmd/worker/worker.go",
        "package main\nfunc RunWorker() {}\n",
    );
    ws.write(
        "src/pages/about.tsx",
        "export function getStaticProps() { return { props: {} }; }\n",
    );

    // Non-entrypoint modules with used, re-exported, internal, `default`, and genuinely dead exports
    ws.write(
        "src/utils/math.ts",
        concat!(
            "function internalCalc(x: number) { return x * 2; }\n",
            "export function usedHelper(x: number) { return internalCalc(x); }\n",
            "export function unusedMathExport() { return 0; }\n",
        ),
    );
    ws.write(
        "src/utils/reexp.ts",
        concat!(
            "export function reexportedFn() { return 42; }\n",
            "export function forgottenReexpSibling() { return 99; }\n",
        ),
    );
    ws.write(
        "src/utils/wildcard.ts",
        "export function barrelWildcardFn() { return 7; }\n",
    );

    // True orphans (`fan_in == 0`, non-entrypoint, non-test)
    ws.write(
        "src/legacy/abandoned.ts",
        "export function deadLegacyFn() { return 'old'; }\n",
    );
    ws.write(
        "src/utils/dangling.ts",
        "export const UNUSED_CONST = 123;\n",
    );

    // Test files (`fan_in == 0`, `is_test == true`) — must be excluded from both orphans and dead-exports
    ws.write(
        "tests/math.test.ts",
        "import { usedHelper } from '../src/utils/math';\nexport function testHelperOnly() { return usedHelper(3); }\n",
    );
    ws.write(
        "src/utils/math.spec.ts",
        "export function specHelperOnly() { return 1; }\n",
    );

    let root = ws.path().to_str().unwrap();
    let _ = parse_cli_json(&["build", "--json", "--root", root]);

    // 1. Verify `orphans` partitions `fan_in == 0` non-test files cleanly and excludes test files.
    let (orphans_json, _) = parse_cli_json(&["orphans", "--json", "--root", root]);
    let entrypoints: Vec<&str> = orphans_json
        .get("entrypoints")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .iter()
        .filter_map(|v| v.get("file").and_then(JsonVal::as_str))
        .collect();
    let orphans: Vec<&str> = orphans_json
        .get("orphans")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .iter()
        .filter_map(|v| v.get("file").and_then(JsonVal::as_str))
        .collect();

    assert_eq!(
        entrypoints,
        vec![
            "cmd/worker/worker.go",
            "src/index.ts",
            "src/main.ts",
            "src/pages/about.tsx",
        ]
    );
    assert_eq!(
        orphans,
        vec!["src/legacy/abandoned.ts", "src/utils/dangling.ts"]
    );
    assert!(!entrypoints.contains(&"tests/math.test.ts"));
    assert!(!orphans.contains(&"tests/math.test.ts"));
    assert!(!orphans.contains(&"src/utils/math.spec.ts"));

    // 2. Verify `dead-exports` flags unused exported symbols while ignoring used exports,
    // named re-exports, wildcard barrel re-exports, entrypoints, unexported symbols, and tests.
    let (dead_json, _) = parse_cli_json(&["dead-exports", "--json", "--root", root]);
    let dead_items: Vec<(&str, &str)> = dead_json
        .get("deadExports")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .iter()
        .map(|d| {
            (
                d.get("file").and_then(JsonVal::as_str).unwrap(),
                d.get("name").and_then(JsonVal::as_str).unwrap(),
            )
        })
        .collect();
    assert_eq!(
        dead_items,
        vec![
            ("src/legacy/abandoned.ts", "deadLegacyFn"),
            ("src/utils/dangling.ts", "UNUSED_CONST"),
            ("src/utils/math.ts", "unusedMathExport"),
            ("src/utils/reexp.ts", "forgottenReexpSibling"),
        ]
    );

    // 3. Verify `dead-exports --prefix src/legacy --json` directory scoping.
    let (scoped_dead, _) =
        parse_cli_json(&["dead-exports", "--prefix", "src/legacy", "--json", "--root", root]);
    let scoped_names: Vec<&str> = scoped_dead
        .get("deadExports")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .iter()
        .filter_map(|d| d.get("name").and_then(JsonVal::as_str))
        .collect();
    assert_eq!(scoped_names, vec!["deadLegacyFn"]);

    // 4. Verify human summary mode for `orphans` and `dead-exports`.
    let human_orphans = run_cli(&["orphans", "--root", root]);
    assert!(human_orphans.status.success());
    assert!(String::from_utf8_lossy(&human_orphans.stdout)
        .contains("orphans: 2 orphans, 4 entrypoints"));

    let human_dead = run_cli(&["dead-exports", "--root", root]);
    assert!(human_dead.status.success());
    assert!(String::from_utf8_lossy(&human_dead.stdout)
        .contains("dead-exports: 4 unused exported symbols"));

    // 5. Direct unit checks on `module_prefix_for_path`, `is_entrypoint_path`, clamping, and `main`/`default` exclusion.
    assert_eq!(module_prefix_for_path("root_only.ts", 2), ".");
    assert_eq!(module_prefix_for_path("a/b/c/d.ts", 0), "a");
    assert_eq!(module_prefix_for_path("a/b/c/d.ts", 2), "a/b");
    assert_eq!(
        module_prefix_for_path("a/b/c/d/e/f/g/h/i/j.ts", 99),
        "a/b/c/d/e/f/g/h"
    );

    assert!(is_entrypoint_path("src/lib.rs"));
    assert!(is_entrypoint_path("src/lang/mod.rs"));
    assert!(is_entrypoint_path("src/cli.rs"));
    assert!(is_entrypoint_path("bin/runner.ts"));
    assert!(is_entrypoint_path("app/dashboard/page.tsx"));
    assert!(is_entrypoint_path("src/routes/users.ts"));
    assert!(!is_entrypoint_path("src/utils/helper.ts"));

    ws.write(
        "src/utils/special_names.ts",
        "export function main() { return 0; }\nexport default function defaultFn() { return 1; }\n",
    );
    let g_direct = build_and_persist(ws.path(), BuildOptions { force: true, ..BuildOptions::default() })
        .expect("rebuild direct");
    let dead_direct = g_direct.find_dead_exports();
    assert!(
        !dead_direct.iter().any(|d| d.name == "main" || d.name == "default"),
        "`main` and `default` symbols must never be flagged in dead-exports"
    );
    assert_eq!(g_direct.module_rollup(0).level, 1);
    assert_eq!(g_direct.module_rollup(42).level, 8);
}

#[test]
fn overlap_disjoint_and_colliding_slices_via_cli() {
    let ws = TempWorkspace::new("phase4-overlap");

    // Two completely isolated islands for disjoint check
    ws.write("src/island_a/a.ts", "export function islandA() { return 1; }\n");
    ws.write("src/island_b/b.ts", "export function islandB() { return 2; }\n");

    // Connected components sharing a core module and a boundary edge
    ws.write("src/core/config.ts", "export const API_URL = 'https://example.test';\n");
    ws.write(
        "src/billing/calc.ts",
        "import { API_URL } from '../core/config';\nexport function calcTotal() { return API_URL.length; }\n",
    );
    ws.write(
        "src/auth/token.ts",
        "import { API_URL } from '../core/config';\nexport function issueToken() { return API_URL; }\n",
    );
    ws.write(
        "src/ui/checkout.ts",
        "import { calcTotal } from '../billing/calc';\nexport function renderCheckout() { return calcTotal(); }\n",
    );

    let root = ws.path().to_str().unwrap();
    let _ = parse_cli_json(&["build", "--json", "--root", root]);

    // 1. Disjoint file sets -> conflicts=false, no shared files/blast/boundary edges
    let (disjoint, _) = parse_cli_json(&[
        "overlap",
        "src/island_a/a.ts",
        "--vs",
        "src/island_b/b.ts",
        "--depth",
        "3",
        "--json",
        "--root",
        root,
    ]);
    assert_eq!(disjoint.get("conflicts").and_then(JsonVal::as_bool), Some(false));
    assert_eq!(disjoint.get("sharedFileCount").and_then(JsonVal::as_usize), Some(0));
    assert_eq!(disjoint.get("sharedBlastCount").and_then(JsonVal::as_usize), Some(0));
    assert_eq!(disjoint.get("boundaryEdgeCount").and_then(JsonVal::as_usize), Some(0));

    // 2. Direct shared file collision
    let (direct, _) = parse_cli_json(&[
        "overlap",
        "src/billing/calc.ts",
        "src/ui/checkout.ts",
        "--vs",
        "src/billing/calc.ts",
        "src/island_b/b.ts",
        "--depth",
        "1",
        "--json",
        "--root",
        root,
    ]);
    assert_eq!(direct.get("conflicts").and_then(JsonVal::as_bool), Some(true));
    let shared_files: Vec<&str> = direct
        .get("sharedFiles")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .iter()
        .filter_map(JsonVal::as_str)
        .collect();
    assert_eq!(shared_files, vec!["src/billing/calc.ts"]);

    // 3. Shared downstream blast-radius collision (`src/core/config.ts`)
    let (blast_overlap, _) = parse_cli_json(&[
        "overlap",
        "src/billing/calc.ts",
        "--vs",
        "src/auth/token.ts",
        "--depth",
        "2",
        "--json",
        "--root",
        root,
    ]);
    assert_eq!(blast_overlap.get("conflicts").and_then(JsonVal::as_bool), Some(true));
    assert_eq!(blast_overlap.get("sharedFileCount").and_then(JsonVal::as_usize), Some(0));
    let shared_down: Vec<&str> = blast_overlap
        .get("sharedDownstream")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .iter()
        .filter_map(JsonVal::as_str)
        .collect();
    assert_eq!(shared_down, vec!["src/core/config.ts"]);
    let blast_files: Vec<&str> = blast_overlap
        .get("sharedBlastRadius")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .iter()
        .filter_map(|v| v.get("file").and_then(JsonVal::as_str))
        .collect();
    assert!(blast_files.contains(&"src/core/config.ts"));

    // 4. Direct boundary edge between slices (`src/ui/checkout.ts -> src/billing/calc.ts`)
    let (boundary, _) = parse_cli_json(&[
        "overlap",
        "src/ui/checkout.ts",
        "--vs",
        "src/billing/calc.ts",
        "--depth",
        "1",
        "--json",
        "--root",
        root,
    ]);
    assert_eq!(boundary.get("conflicts").and_then(JsonVal::as_bool), Some(true));
    let boundary_pairs: Vec<(&str, &str)> = boundary
        .get("boundaryEdges")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .iter()
        .map(|e| {
            (
                e.get("from").and_then(JsonVal::as_str).unwrap(),
                e.get("to").and_then(JsonVal::as_str).unwrap(),
            )
        })
        .collect();
    assert_eq!(
        boundary_pairs,
        vec![("src/ui/checkout.ts", "src/billing/calc.ts")]
    );

    // 5. Human summary mode
    let human = run_cli(&[
        "overlap",
        "src/ui/checkout.ts",
        "--vs",
        "src/billing/calc.ts",
        "--depth",
        "1",
        "--root",
        root,
    ]);
    assert!(human.status.success());
    let human_text = String::from_utf8_lossy(&human.stdout);
    assert!(human_text.contains("overlap: conflicts=true"));
    assert!(human_text.contains("boundary: src/ui/checkout.ts -> src/billing/calc.ts"));
}

#[test]
fn subgraph_internal_and_boundary_contract_edges_via_cli() {
    let ws = TempWorkspace::new("phase4-subgraph");

    ws.write(
        "src/app/router.ts",
        "import { createOrder } from '../orders/service';\nexport function handlePost() { return createOrder(); }\n",
    );
    ws.write(
        "src/orders/service.ts",
        "import { validateOrder } from './validator';\nimport { queryDb } from '../db/client';\nexport function createOrder() { return validateOrder() && queryDb(); }\n",
    );
    ws.write(
        "src/orders/validator.ts",
        "export function validateOrder() { return true; }\n",
    );
    ws.write(
        "src/db/client.ts",
        "export function queryDb() { return true; }\n",
    );

    let root = ws.path().to_str().unwrap();
    let _ = parse_cli_json(&["build", "--json", "--root", root]);

    // Depth 0: exact seed slice (`service.ts` + `validator.ts`)
    let (sub0, _) = parse_cli_json(&[
        "subgraph",
        "src/orders/service.ts",
        "src/orders/validator.ts",
        "--depth",
        "0",
        "--json",
        "--root",
        root,
    ]);
    assert_eq!(sub0.get("found").and_then(JsonVal::as_bool), Some(true));
    let nodes0: Vec<&str> = sub0
        .get("nodes")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .iter()
        .filter_map(|n| n.get("file").and_then(JsonVal::as_str))
        .collect();
    assert_eq!(nodes0, vec!["src/orders/service.ts", "src/orders/validator.ts"]);

    let internal0 = sub0.get("internalEdges").and_then(JsonVal::as_arr).unwrap();
    assert_eq!(internal0.len(), 1);
    assert_eq!(
        internal0[0].get("from").and_then(JsonVal::as_str),
        Some("src/orders/service.ts")
    );
    assert_eq!(
        internal0[0].get("to").and_then(JsonVal::as_str),
        Some("src/orders/validator.ts")
    );
    let internal_syms: Vec<&str> = internal0[0]
        .get("symbols")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .iter()
        .filter_map(JsonVal::as_str)
        .collect();
    assert!(internal_syms.contains(&"validateOrder"));

    let inbound0 = sub0.get("boundaryInbound").and_then(JsonVal::as_arr).unwrap();
    assert_eq!(inbound0.len(), 1);
    assert_eq!(
        inbound0[0].get("from").and_then(JsonVal::as_str),
        Some("src/app/router.ts")
    );
    assert_eq!(
        inbound0[0].get("to").and_then(JsonVal::as_str),
        Some("src/orders/service.ts")
    );
    let inbound_syms: Vec<&str> = inbound0[0]
        .get("symbols")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .iter()
        .filter_map(JsonVal::as_str)
        .collect();
    assert!(inbound_syms.contains(&"createOrder"));

    let outbound0 = sub0.get("boundaryOutbound").and_then(JsonVal::as_arr).unwrap();
    assert_eq!(outbound0.len(), 1);
    assert_eq!(
        outbound0[0].get("from").and_then(JsonVal::as_str),
        Some("src/orders/service.ts")
    );
    assert_eq!(
        outbound0[0].get("to").and_then(JsonVal::as_str),
        Some("src/db/client.ts")
    );
    let outbound_syms: Vec<&str> = outbound0[0]
        .get("symbols")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .iter()
        .filter_map(JsonVal::as_str)
        .collect();
    assert!(outbound_syms.contains(&"queryDb"));

    // Depth 1 around `service.ts` pulls in all 4 nodes with 0 boundary edges left
    let (sub1, _) = parse_cli_json(&[
        "subgraph",
        "src/orders/service.ts",
        "--depth",
        "1",
        "--json",
        "--root",
        root,
    ]);
    assert_eq!(sub1.get("nodeCount").and_then(JsonVal::as_usize), Some(4));
    assert_eq!(sub1.get("internalEdgeCount").and_then(JsonVal::as_usize), Some(3));
    assert_eq!(sub1.get("boundaryInboundCount").and_then(JsonVal::as_usize), Some(0));
    assert_eq!(sub1.get("boundaryOutboundCount").and_then(JsonVal::as_usize), Some(0));

    // Human summary
    let human = run_cli(&[
        "subgraph",
        "src/orders/service.ts",
        "src/orders/validator.ts",
        "--depth",
        "0",
        "--root",
        root,
    ]);
    assert!(human.status.success());
    assert!(String::from_utf8_lossy(&human.stdout).contains(
        "subgraph: 2 nodes, 1 internal edges, 1 inbound boundary edges, 1 outbound boundary edges"
    ));
}

#[test]
fn diff_against_baseline_detects_cycles_edges_removed_exports_and_rejects_unsafe_paths() {
    let ws = TempWorkspace::new("phase4-diff");

    ws.write(
        "src/a.ts",
        "import { helperB } from './b';\nexport function alpha() { return helperB(); }\n",
    );
    ws.write(
        "src/b.ts",
        "export function helperB() { return 1; }\nexport function legacyExport() { return 2; }\n",
    );
    ws.write("src/c.ts", "export function gamma() { return 3; }\n");

    let root = ws.path().to_str().unwrap();
    let _ = parse_cli_json(&["build", "--json", "--root", root]);

    // Save baseline graph snapshot inside workspace
    let baseline_bytes = fs::read(ws.path().join(GRAPH_REL_PATH)).expect("read baseline graph");
    fs::create_dir_all(ws.path().join("snapshots")).expect("create snapshots dir");
    fs::write(ws.path().join("snapshots/baseline.json"), &baseline_bytes).expect("write baseline");

    // Mutate workspace: introduce a cycle (b -> a), add edge (a -> c), remove `legacyExport`
    ws.write(
        "src/a.ts",
        "import { helperB } from './b';\nimport { gamma } from './c';\nexport function alpha() { return helperB() + gamma(); }\n",
    );
    ws.write(
        "src/b.ts",
        "import { alpha } from './a';\nexport function helperB() { return alpha(); }\n",
    );
    let _ = parse_cli_json(&["build", "--force", "--json", "--root", root]);

    let (diff_json, _) = parse_cli_json(&[
        "diff",
        "--against",
        "snapshots/baseline.json",
        "--json",
        "--root",
        root,
    ]);
    assert_eq!(diff_json.get("hasChanges").and_then(JsonVal::as_bool), Some(true));

    // Verify added edges (`b -> a` and `a -> c`)
    let added_edges: Vec<(&str, &str)> = diff_json
        .get("addedEdges")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .iter()
        .map(|e| {
            (
                e.get("from").and_then(JsonVal::as_str).unwrap(),
                e.get("to").and_then(JsonVal::as_str).unwrap(),
            )
        })
        .collect();
    assert!(added_edges.contains(&("src/a.ts", "src/c.ts")));
    assert!(added_edges.contains(&("src/b.ts", "src/a.ts")));

    // Verify newly introduced cycle (`src/a.ts`, `src/b.ts`)
    let new_cycles = diff_json.get("newCycles").and_then(JsonVal::as_arr).unwrap();
    assert_eq!(new_cycles.len(), 1);
    let cycle_nodes: Vec<&str> = new_cycles[0]
        .get("nodes")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .iter()
        .filter_map(JsonVal::as_str)
        .collect();
    assert_eq!(cycle_nodes, vec!["src/a.ts", "src/b.ts"]);

    // Verify removed export (`legacyExport` from `src/b.ts`)
    let removed_exports = diff_json
        .get("removedExports")
        .and_then(JsonVal::as_arr)
        .unwrap();
    assert!(removed_exports.iter().any(|re| {
        re.get("file").and_then(JsonVal::as_str) == Some("src/b.ts")
            && re.get("name").and_then(JsonVal::as_str) == Some("legacyExport")
            && re.get("fileRemoved").and_then(JsonVal::as_bool) == Some(false)
    }));

    // Human summary mode
    let human = run_cli(&[
        "diff",
        "--against",
        "snapshots/baseline.json",
        "--root",
        root,
    ]);
    assert!(human.status.success());
    let human_text = String::from_utf8_lossy(&human.stdout);
    assert!(human_text.contains("diff (against snapshots/baseline.json):"));
    assert!(human_text.contains("+1/-0 cycles"));

    // Reject `..`-escaped `--against` path (fail-closed)
    let trav = run_cli(&[
        "diff",
        "--against",
        "../outside-baseline.json",
        "--json",
        "--root",
        root,
    ]);
    assert!(!trav.status.success());
    let trav_json = parse_json(String::from_utf8_lossy(&trav.stdout).trim()).expect("error json");
    assert_eq!(trav_json.get("ok").and_then(JsonVal::as_bool), Some(false));
    assert_eq!(
        trav_json
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonVal::as_str),
        Some("path_traversal")
    );

    // Reject symlinked `--against` path (fail-closed)
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let link_path = ws.path().join("snapshots/symlink-baseline.json");
        symlink(ws.path().join("snapshots/baseline.json"), &link_path).expect("create symlink");
        let sym_out = run_cli(&[
            "diff",
            "--against",
            "snapshots/symlink-baseline.json",
            "--json",
            "--root",
            root,
        ]);
        assert!(!sym_out.status.success());
        let sym_json =
            parse_json(String::from_utf8_lossy(&sym_out.stdout).trim()).expect("symlink error json");
        assert_eq!(sym_json.get("ok").and_then(JsonVal::as_bool), Some(false));
        assert_eq!(
            sym_json
                .get("error")
                .and_then(|e| e.get("code"))
                .and_then(JsonVal::as_str),
            Some("symlink_refused")
        );
    }
}

#[test]
fn batch_jsonl_executes_heterogeneous_queries_with_per_line_errors_and_8kib_cap() {
    let ws = TempWorkspace::new("phase4-batch");

    ws.write(
        "src/index.ts",
        "import { compute } from './math';\nexport function run() { return compute(4); }\n",
    );
    ws.write(
        "src/math.ts",
        "export function compute(x: number) { return x * 2; }\n",
    );
    ws.write(
        "src/util.ts",
        "export function noop() { return 0; }\n",
    );

    let root = ws.path().to_str().unwrap();
    let _ = parse_cli_json(&["build", "--json", "--root", root]);

    let batch_input = [
        r#"{"id":"q1","cmd":"deps","files":["src/index.ts"]}"#,
        r#"{"id":"q2","cmd":"symbol","name":"compute"}"#,
        r#"{not valid json"#,
        r#"{"cmd":"nonexistent-cmd"}"#,
        r#"{"cmd":"deps","files":["../escape.ts"]}"#,
        r#"{"id":"q6","cmd":"stats"}"#,
        r#"{"id":"q7","cmd":"subgraph","files":["src/math.ts"],"depth":1}"#,
    ]
    .join("\n");

    let out = run_cli_with_stdin(&["batch", "--json", "--root", root], batch_input.as_bytes());
    assert!(
        out.status.success(),
        "batch CLI failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).expect("valid UTF-8");
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 7, "expected one JSONL line per batch request");

    for (idx, line) in lines.iter().enumerate() {
        assert!(
            line.len() + 1 <= MAX_OUTPUT_BYTES,
            "batch line {idx} exceeded {MAX_OUTPUT_BYTES} bytes ({} bytes)",
            line.len() + 1
        );
    }

    let r0 = parse_json(lines[0]).expect("line 0 json");
    assert_eq!(r0.get("ok").and_then(JsonVal::as_bool), Some(true));
    assert_eq!(r0.get("id").and_then(JsonVal::as_str), Some("q1"));
    assert_eq!(r0.get("command").and_then(JsonVal::as_str), Some("deps"));

    let r1 = parse_json(lines[1]).expect("line 1 json");
    assert_eq!(r1.get("ok").and_then(JsonVal::as_bool), Some(true));
    assert_eq!(r1.get("id").and_then(JsonVal::as_str), Some("q2"));
    assert_eq!(r1.get("definitionCount").and_then(JsonVal::as_usize), Some(1));

    // Malformed JSON -> graceful per-line error object
    let r2 = parse_json(lines[2]).expect("line 2 error json");
    assert_eq!(r2.get("ok").and_then(JsonVal::as_bool), Some(false));
    assert_eq!(
        r2.get("error").and_then(|e| e.get("code")).and_then(JsonVal::as_str),
        Some("usage")
    );

    // Unknown command -> graceful per-line error object
    let r3 = parse_json(lines[3]).expect("line 3 error json");
    assert_eq!(r3.get("ok").and_then(JsonVal::as_bool), Some(false));
    assert_eq!(
        r3.get("error").and_then(|e| e.get("code")).and_then(JsonVal::as_str),
        Some("usage")
    );

    // Path traversal inside batch line -> graceful per-line path_traversal error
    let r4 = parse_json(lines[4]).expect("line 4 error json");
    assert_eq!(r4.get("ok").and_then(JsonVal::as_bool), Some(false));
    assert_eq!(
        r4.get("error").and_then(|e| e.get("code")).and_then(JsonVal::as_str),
        Some("path_traversal")
    );

    let r5 = parse_json(lines[5]).expect("line 5 json");
    assert_eq!(r5.get("ok").and_then(JsonVal::as_bool), Some(true));
    assert_eq!(r5.get("id").and_then(JsonVal::as_str), Some("q6"));
    assert_eq!(r5.get("nodeCount").and_then(JsonVal::as_usize), Some(3));

    let r6 = parse_json(lines[6]).expect("line 6 json");
    assert_eq!(r6.get("ok").and_then(JsonVal::as_bool), Some(true));
    assert_eq!(r6.get("id").and_then(JsonVal::as_str), Some("q7"));
    assert_eq!(r6.get("nodeCount").and_then(JsonVal::as_usize), Some(2));

    // Human summary mode
    let human = run_cli_with_stdin(&["batch", "--root", root], batch_input.as_bytes());
    assert!(human.status.success());
    assert!(String::from_utf8_lossy(&human.stdout)
        .contains("batch: 7 queries executed (4 ok, 3 errors)"));
}

#[test]
fn export_mermaid_and_dot_modules_neighborhood_sanitization_and_atomic_out() {
    let ws = TempWorkspace::new("phase4-export");

    ws.write(
        "src/app/main.ts",
        "import { startEngine } from '../core/engine';\nimport { weirdFn } from '../weird/a[b](c);d';\nexport function main() { return startEngine() + weirdFn(); }\n",
    );
    ws.write(
        "src/core/engine.ts",
        "import { formatOut } from '../util/fmt';\nexport function startEngine() { return formatOut('ok'); }\n",
    );
    ws.write(
        "src/util/fmt.ts",
        "export function formatOut(s: string) { return s; }\n",
    );
    ws.write(
        "src/weird/a[b](c);d.ts",
        "export function weirdFn() { return 'x'; }\n",
    );

    let root = ws.path().to_str().unwrap();
    let _ = parse_cli_json(&["build", "--json", "--root", root]);

    // 1. Full module view (Mermaid)
    let mmd_mod = run_cli(&["export", "--format", "mermaid", "--level", "2", "--root", root]);
    assert!(mmd_mod.status.success());
    let mmd_mod_str = String::from_utf8(mmd_mod.stdout).expect("utf8 mermaid");
    assert!(mmd_mod_str.starts_with("flowchart LR\n"));
    assert!(mmd_mod_str.contains("\"src/app\""));
    assert!(mmd_mod_str.contains("\"src/core\""));
    assert!(mmd_mod_str.contains("\"src/util\""));
    assert!(mmd_mod_str.contains(" --> "));

    // 2. Full module view (Graphviz DOT)
    let dot_mod = run_cli(&["export", "--format", "dot", "--level", "2", "--root", root]);
    assert!(dot_mod.status.success());
    let dot_mod_str = String::from_utf8(dot_mod.stdout).expect("utf8 dot");
    assert!(dot_mod_str.starts_with("digraph crew_graph {\n"));
    assert!(dot_mod_str.contains("rankdir=LR;"));
    assert!(dot_mod_str.contains("label=\"src/app\""));
    assert!(dot_mod_str.contains(" -> "));
    assert!(dot_mod_str.trim_end().ends_with('}'));

    // 3. Single-file neighborhood view (Mermaid + label sanitization)
    let mmd_nb = run_cli(&[
        "export",
        "--format",
        "mermaid",
        "src/app/main.ts",
        "--depth",
        "1",
        "--root",
        root,
    ]);
    assert!(mmd_nb.status.success());
    let mmd_nb_str = String::from_utf8(mmd_nb.stdout).expect("utf8 nb mermaid");
    assert!(mmd_nb_str.starts_with("flowchart LR\n"));
    assert!(mmd_nb_str.contains("\"src/app/main.ts\""));
    assert!(mmd_nb_str.contains("\"src/core/engine.ts\""));
    // Special chars `[`, `]`, `(`, `)`, `;` in filename must be entity-escaped in Mermaid labels
    assert!(mmd_nb_str.contains("src/weird/a&#91;b&#93;&#40;c&#41;&#59;d.ts"));
    assert!(!mmd_nb_str.contains("a[b](c);d.ts"));

    // 4. Single-file neighborhood view (DOT) + atomic `--out` write
    let (dot_nb_json, _) = parse_cli_json(&[
        "export",
        "--format",
        "dot",
        "src/core/engine.ts",
        "--depth",
        "1",
        "--out",
        "diagrams/engine.dot",
        "--json",
        "--root",
        root,
    ]);
    assert_eq!(dot_nb_json.get("format").and_then(JsonVal::as_str), Some("dot"));
    assert_eq!(dot_nb_json.get("scope").and_then(JsonVal::as_str), Some("neighborhood"));
    assert_eq!(
        dot_nb_json.get("outPath").and_then(JsonVal::as_str),
        Some("diagrams/engine.dot")
    );
    let written_dot =
        fs::read_to_string(ws.path().join("diagrams/engine.dot")).expect("read exported dot");
    assert!(written_dot.starts_with("digraph crew_graph {\n"));
    assert!(written_dot.contains("label=\"src/app/main.ts\""));
    assert!(written_dot.contains("label=\"src/core/engine.ts\""));
    assert!(written_dot.contains("label=\"src/util/fmt.ts\""));

    // Atomic `--out` in raw (non-JSON) Mermaid mode
    let raw_out = run_cli(&[
        "export",
        "--format",
        "mermaid",
        "--out",
        "diagrams/modules.mmd",
        "--root",
        root,
    ]);
    assert!(raw_out.status.success());
    let written_mmd =
        fs::read_to_string(ws.path().join("diagrams/modules.mmd")).expect("read exported mmd");
    assert!(written_mmd.starts_with("flowchart LR\n"));

    // 5. Direct unit assertions on hostile Mermaid/DOT label sanitization
    let hostile = "foo\"]; click n0 \"javascript:alert(1)\"\n<script>&|`;\\";
    let safe_mmd = sanitize_mermaid_label(hostile);
    assert!(!safe_mmd.contains('"'));
    assert!(!safe_mmd.contains('\n'));
    assert!(!safe_mmd.contains('['));
    assert!(!safe_mmd.contains(']'));
    assert!(!safe_mmd.contains('<'));
    assert!(!safe_mmd.contains('>'));
    assert!(!safe_mmd.contains('|'));
    assert!(!safe_mmd.contains('`'));
    assert!(!safe_mmd.contains('\\'));
    assert!(safe_mmd.contains("&quot;&#93;&#59; click"));
    assert!(safe_mmd.contains("&lt;script&gt;"));

    let safe_dot = sanitize_dot_label("a\"b\\c\nd");
    assert_eq!(safe_dot, "a\\\"b\\\\c d");
}

#[test]
fn phase5_tsconfig_jsonc_baseurl_and_wildcard_paths_resolution() {
    let ws = TempWorkspace::new("phase5-tsconfig-jsonc");

    // JSONC with `//` line comments, `/* ... */` block comments, and trailing commas
    ws.write(
        "tsconfig.json",
        r#"{
  // Base configuration for monorepo aliases
  "compilerOptions": {
    /* Resolve non-relative paths from repo root */
    "baseUrl": ".",
    "paths": {
      "@core/*": ["packages/core/src/*",],
    },
  },
}
"#,
    );
    ws.write(
        "packages/core/src/math.ts",
        "export function add(a: number, b: number) { return a + b; }\n",
    );
    ws.write(
        "packages/core/src/index.ts",
        "export { add } from './math';\n",
    );
    ws.write(
        "apps/web/src/app.ts",
        concat!(
            "import { add } from '@core/math';\n",
            "import * as core from 'packages/core/src';\n",
            "export function run() { return add(1, 2) + Number(Boolean(core)); }\n",
        ),
    );

    let root = ws.path().to_str().unwrap();
    let _ = parse_cli_json(&["build", "--json", "--root", root]);

    let (deps_json, _) = parse_cli_json(&["deps", "apps/web/src/app.ts", "--json", "--root", root]);
    let dep_files: Vec<&str> = deps_json
        .get("dependencies")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .iter()
        .filter_map(|e| e.get("file").and_then(JsonVal::as_str))
        .collect();
    assert_eq!(
        dep_files,
        vec!["packages/core/src/index.ts", "packages/core/src/math.ts"]
    );

    let (unres_json, _) = parse_cli_json(&["unresolved", "--json", "--root", root]);
    assert_eq!(unres_json.get("count").and_then(JsonVal::as_usize), Some(0));
}

#[test]
fn phase5_package_json_and_cargo_workspace_cross_package_resolution() {
    let ws = TempWorkspace::new("phase5-workspaces");

    // Node/JS workspace
    ws.write(
        "package.json",
        r#"{
  "name": "acme-monorepo",
  "private": true,
  "workspaces": ["packages/*", "apps/*"]
}
"#,
    );
    ws.write(
        "packages/ui/package.json",
        r#"{
  "name": "@acme/ui",
  "main": "./src/index.ts",
  "exports": {
    ".": "./src/index.ts",
    "./button": "./src/button.ts"
  }
}
"#,
    );
    ws.write(
        "packages/ui/src/index.ts",
        "export { Button } from './button';\n",
    );
    ws.write(
        "packages/ui/src/button.ts",
        "export function Button() { return 'btn'; }\n",
    );
    ws.write(
        "apps/web/package.json",
        r#"{"name": "@acme/web", "private": true}"#,
    );
    ws.write(
        "apps/web/src/main.ts",
        concat!(
            "import * as ui from '@acme/ui';\n",
            "import { Button } from '@acme/ui/button';\n",
            "export const view = [ui, Button];\n",
        ),
    );

    // Rust Cargo multi-crate workspace
    ws.write(
        "Cargo.toml",
        concat!(
            "[workspace]\n",
            "members = [\"crates/*\"]\n",
        ),
    );
    ws.write(
        "crates/engine/Cargo.toml",
        concat!(
            "[package]\n",
            "name = \"acme-engine\"\n",
            "version = \"0.1.0\"\n",
        ),
    );
    ws.write(
        "crates/engine/src/lib.rs",
        "pub mod graph;\npub fn init() {}\n",
    );
    ws.write(
        "crates/engine/src/graph.rs",
        "pub struct Engine;\n",
    );
    ws.write(
        "crates/cli/Cargo.toml",
        concat!(
            "[package]\n",
            "name = \"acme-cli\"\n",
            "version = \"0.1.0\"\n",
        ),
    );
    ws.write(
        "crates/cli/src/main.rs",
        concat!(
            "use acme_engine::graph::Engine;\n",
            "use acme_engine::init;\n",
            "fn main() { init(); let _ = Engine; }\n",
        ),
    );

    let root = ws.path().to_str().unwrap();
    let _ = parse_cli_json(&["build", "--json", "--root", root]);

    let (js_deps, _) = parse_cli_json(&["deps", "apps/web/src/main.ts", "--json", "--root", root]);
    let js_targets: Vec<&str> = js_deps
        .get("dependencies")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .iter()
        .filter_map(|e| e.get("file").and_then(JsonVal::as_str))
        .collect();
    assert_eq!(
        js_targets,
        vec!["packages/ui/src/button.ts", "packages/ui/src/index.ts"]
    );

    let (rs_deps, _) =
        parse_cli_json(&["deps", "crates/cli/src/main.rs", "--json", "--root", root]);
    let rs_targets: Vec<&str> = rs_deps
        .get("dependencies")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .iter()
        .filter_map(|e| e.get("file").and_then(JsonVal::as_str))
        .collect();
    assert_eq!(
        rs_targets,
        vec!["crates/engine/src/graph.rs", "crates/engine/src/lib.rs"]
    );
}

#[cfg(unix)]
#[test]
fn phase5_workspace_config_symlinks_outside_root_are_refused() {
    use std::os::unix::fs::symlink;

    let outside = TempWorkspace::new("phase5-outside-secret");
    outside.write("secret.json", r#"{"compilerOptions":{"baseUrl":"."}}"#);
    outside.write("secret.toml", "[workspace]\nmembers = [\"crates/*\"]\n");

    for (config_name, target_file) in [
        ("tsconfig.json", "secret.json"),
        ("package.json", "secret.json"),
        ("Cargo.toml", "secret.toml"),
    ] {
        let ws = TempWorkspace::new(&format!("phase5-symlink-{}", config_name.replace('.', "-")));
        ws.write("src/app.ts", "export const ok = 1;\n");
        symlink(outside.path().join(target_file), ws.path().join(config_name))
            .expect("create malicious config symlink");

        let err = build_and_persist(ws.path(), BuildOptions::default())
            .expect_err(&format!("symlinked {config_name} must be refused"));
        assert!(
            matches!(err, GraphError::Walk(WalkError::SymlinkRefused(_))),
            "expected SymlinkRefused for {config_name}, got: {err}"
        );

        let root = ws.path().to_str().unwrap();
        let out = run_cli(&["build", "--json", "--root", root]);
        assert!(!out.status.success(), "CLI must fail on symlinked {config_name}");
        let stdout_str = String::from_utf8(out.stdout).expect("utf8 error json");
        let parsed = parse_json(&stdout_str).expect("valid error json");
        assert_eq!(
            parsed.get("error").and_then(|e| e.get("code")).and_then(JsonVal::as_str),
            Some("symlink_refused")
        );
    }
}

#[test]
fn phase5_externals_and_unresolved_queries_separate_packages_from_broken_local_imports() {
    let ws = TempWorkspace::new("phase5-externals-unresolved");

    ws.write("src/util.ts", "export const VERSION = '1.0';\n");
    ws.write(
        "src/app.ts",
        concat!(
            "import React from 'react';\n",
            "import { readFile } from 'node:fs/promises';\n",
            "import { Button } from '@acme/design/button';\n",
            "import { VERSION } from './util';\n",
            "import { missing } from './does-not-exist';\n",
            "import { ghost } from '@/missing-alias';\n",
            "export const info = [React, readFile, Button, VERSION, missing, ghost];\n",
        ),
    );
    ws.write(
        "src/worker.ts",
        concat!(
            "import fs from 'node:fs';\n",
            "import { render } from 'react/dom';\n",
            "export const w = [fs, render];\n",
        ),
    );
    ws.write(
        "src/lib.rs",
        concat!(
            "mod missing_mod;\n",
            "use serde::Serialize;\n",
            "use reqwest::Client;\n",
            "use crate::ghost_mod::Ghost;\n",
            "pub fn run(_c: Client) {}\n",
        ),
    );
    ws.write(
        "src/fetch.py",
        concat!(
            "import requests.sessions\n",
            "from . import missing_sibling\n",
            "def get(): return requests.sessions\n",
        ),
    );
    ws.write(
        "src/server.go",
        concat!(
            "package main\n",
            "import (\n",
            "    \"net/http\"\n",
            "    \"github.com/acme/sdk/v2/client\"\n",
            ")\n",
            "func main() { _ = http.StatusOK; _ = client.New }\n",
        ),
    );
    ws.write(
        "src/native.cpp",
        concat!(
            "#include <stdio.h>\n",
            "#include \"missing_header.h\"\n",
            "int init() { return 0; }\n",
        ),
    );

    let root = ws.path().to_str().unwrap();
    let _ = parse_cli_json(&["build", "--json", "--root", root]);

    // 1. `externals --json` lists normalized external/stdlib packages with usage counts & files.
    let (ext_json, _) = parse_cli_json(&["externals", "--json", "--root", root]);
    assert_eq!(ext_json.get("command").and_then(JsonVal::as_str), Some("externals"));
    let pkg_map: BTreeMap<String, (usize, Vec<String>)> = ext_json
        .get("packages")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .iter()
        .map(|p| {
            let name = p.get("package").and_then(JsonVal::as_str).unwrap().to_string();
            let count = p.get("count").and_then(JsonVal::as_usize).unwrap();
            let files = p
                .get("files")
                .and_then(JsonVal::as_arr)
                .unwrap()
                .iter()
                .filter_map(JsonVal::as_str)
                .map(str::to_string)
                .collect();
            (name, (count, files))
        })
        .collect();

    assert_eq!(
        pkg_map.get("node:fs"),
        Some(&(2, vec!["src/app.ts".to_string(), "src/worker.ts".to_string()]))
    );
    assert_eq!(
        pkg_map.get("react"),
        Some(&(2, vec!["src/app.ts".to_string(), "src/worker.ts".to_string()]))
    );
    assert_eq!(
        pkg_map.get("@acme/design"),
        Some(&(1, vec!["src/app.ts".to_string()]))
    );
    assert_eq!(
        pkg_map.get("serde"),
        Some(&(1, vec!["src/lib.rs".to_string()]))
    );
    assert_eq!(
        pkg_map.get("reqwest"),
        Some(&(1, vec!["src/lib.rs".to_string()]))
    );
    assert_eq!(
        pkg_map.get("requests"),
        Some(&(1, vec!["src/fetch.py".to_string()]))
    );
    assert_eq!(
        pkg_map.get("net/http"),
        Some(&(1, vec!["src/server.go".to_string()]))
    );
    assert_eq!(
        pkg_map.get("github.com/acme/sdk"),
        Some(&(1, vec!["src/server.go".to_string()]))
    );
    // Local / broken imports must NEVER leak into `externals`
    assert!(!pkg_map.contains_key("./util"));
    assert!(!pkg_map.contains_key("./does-not-exist"));
    assert!(!pkg_map.contains_key("@/missing-alias"));
    assert!(!pkg_map.contains_key("crate"));
    assert!(!pkg_map.contains_key("missing_header.h"));

    // 2. `externals --package <pkg> --json` filters to a single package.
    let (pkg_only, _) =
        parse_cli_json(&["externals", "--package", "reqwest", "--json", "--root", root]);
    assert_eq!(pkg_only.get("package").and_then(JsonVal::as_str), Some("reqwest"));
    assert_eq!(pkg_only.get("packageCount").and_then(JsonVal::as_usize), Some(1));
    let pkg_only_arr = pkg_only.get("packages").and_then(JsonVal::as_arr).unwrap();
    assert_eq!(
        pkg_only_arr[0].get("files").and_then(JsonVal::as_arr).unwrap()[0].as_str(),
        Some("src/lib.rs")
    );

    // 3. `externals <file> --json` scopes to a single file.
    let (file_ext, _) = parse_cli_json(&["externals", "src/lib.rs", "--json", "--root", root]);
    assert_eq!(file_ext.get("file").and_then(JsonVal::as_str), Some("src/lib.rs"));
    assert_eq!(file_ext.get("found").and_then(JsonVal::as_bool), Some(true));
    assert_eq!(file_ext.get("packageCount").and_then(JsonVal::as_usize), Some(2));

    // 4. `unresolved --json` returns only broken local/relative imports with file, line, raw, kind.
    let (unres_json, _) = parse_cli_json(&["unresolved", "--json", "--root", root]);
    assert_eq!(unres_json.get("command").and_then(JsonVal::as_str), Some("unresolved"));
    let unres_items: Vec<(String, usize, String, String)> = unres_json
        .get("unresolved")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .iter()
        .map(|u| {
            (
                u.get("file").and_then(JsonVal::as_str).unwrap().to_string(),
                u.get("line").and_then(JsonVal::as_usize).unwrap(),
                u.get("raw").and_then(JsonVal::as_str).unwrap().to_string(),
                u.get("kind").and_then(JsonVal::as_str).unwrap().to_string(),
            )
        })
        .collect();

    assert!(unres_items.contains(&(
        "src/app.ts".to_string(),
        5,
        "./does-not-exist".to_string(),
        "js_module".to_string()
    )));
    assert!(unres_items.contains(&(
        "src/app.ts".to_string(),
        6,
        "@/missing-alias".to_string(),
        "js_module".to_string()
    )));
    assert!(unres_items.contains(&(
        "src/lib.rs".to_string(),
        1,
        "missing_mod".to_string(),
        "rust_mod".to_string()
    )));
    assert!(unres_items.contains(&(
        "src/lib.rs".to_string(),
        4,
        "crate::ghost_mod::Ghost".to_string(),
        "rust_use".to_string()
    )));
    assert!(unres_items.contains(&(
        "src/native.cpp".to_string(),
        2,
        "missing_header.h".to_string(),
        "relative_or_path".to_string()
    )));
    assert!(unres_items
        .iter()
        .any(|(f, _, _, k)| f == "src/fetch.py" && k == "python_from"));
    // Resolved local imports and external packages must NOT appear in `unresolved`
    assert!(!unres_items.iter().any(|(_, _, r, _)| r == "./util" || r == "react" || r == "serde::Serialize"));

    // 5. `unresolved <file> --json` scopes to a single file.
    let (file_unres, _) = parse_cli_json(&["unresolved", "src/app.ts", "--json", "--root", root]);
    assert_eq!(file_unres.get("count").and_then(JsonVal::as_usize), Some(2));

    // 6. Human summaries render cleanly.
    let ext_human = run_cli(&["externals", "--root", root]);
    assert!(ext_human.status.success());
    let ext_text = String::from_utf8_lossy(&ext_human.stdout);
    assert!(ext_text.contains("externals:"));
    assert!(ext_text.contains("node:fs"));

    let unres_human = run_cli(&["unresolved", "--root", root]);
    assert!(unres_human.status.success());
    let unres_text = String::from_utf8_lossy(&unres_human.stdout);
    assert!(unres_text.contains("unresolved:"));
    assert!(unres_text.contains("./does-not-exist"));

    // 7. Older v1 `graph.json` without `externals`/`unresolved` keys deserializes cleanly with empty defaults.
    let legacy_v1 = parse_json(
        r#"{"schema":"crew.code-graph.v1","version":"0.1.0","owner":"crew-graph","builtAt":1,"nodes":[],"edges":[],"fileCache":{},"symbols":{},"stats":{"nodeCount":0,"edgeCount":0,"cycleCount":0,"symbolCount":0}}"#,
    )
    .expect("parse legacy v1 json");
    let loaded = CodeGraph::from_json_val(&legacy_v1).expect("load legacy v1 graph");
    assert!(loaded.externals.is_empty());
    assert!(loaded.unresolved.is_empty());
}

#[test]
fn phase6_stores_multi_language_sinks_and_ignores_comments() {
    let ws = TempWorkspace::new("phase6-stores-multilang");

    ws.write(
        "src/rust_sinks.rs",
        concat!(
            "use std::collections::HashMap;\n",
            "use std::fs;\n",
            "use std::process::Command;\n",
            "use std::sync::{LazyLock, Mutex};\n",
            "\n",
            "static RUST_CACHE: LazyLock<Mutex<HashMap<String, String>>> = LazyLock::new(|| Mutex::new(HashMap::new()));\n",
            "\n",
            "// fs::write(\"comment_fake.txt\", \"should_be_ignored\");\n",
            "/* Command::new(\"comment_block_fake\"); */\n",
            "pub fn save_rust(key: &str, val: &str) {\n",
            "    let _ = fs::write(\"out.txt\", val);\n",
            "    db.execute(\"INSERT INTO audit_log (k, v) VALUES (?, ?)\");\n",
            "    RUST_CACHE.lock().unwrap().insert(key.to_string(), val.to_string());\n",
            "    let _ = Command::new(\"sh\").arg(\"-c\").arg(\"echo ok\");\n",
            "}\n",
        ),
    );

    ws.write(
        "src/ts_sinks.ts",
        concat!(
            "import * as fs from 'node:fs';\n",
            "\n",
            "const tsCache = new Map<string, string>();\n",
            "// fs.writeFileSync('comment_fake.ts', 'nope');\n",
            "export async function saveTs(id: string, body: string) {\n",
            "    fs.writeFileSync('ts-out.json', body);\n",
            "    await pool.query('UPDATE accounts SET payload = $1 WHERE id = $2');\n",
            "    tsCache.set(id, body);\n",
            "    await fetch('https://api.example.com/events', { method: 'POST', body });\n",
            "}\n",
        ),
    );

    ws.write(
        "src/py_sinks.py",
        concat!(
            "from pathlib import Path\n",
            "import subprocess\n",
            "\n",
            "PY_CACHE = {}\n",
            "# open('comment_fake.txt', 'w')\n",
            "def save_py(key, payload):\n",
            "    Path('py-out.txt').write_text(payload)\n",
            "    cursor.execute('DELETE FROM sessions WHERE key = ?')\n",
            "    PY_CACHE[key] = payload\n",
            "    subprocess.run(['echo', 'ok'])\n",
        ),
    );

    ws.write(
        "src/go_sinks.go",
        concat!(
            "package sinks\n",
            "\n",
            "import (\n",
            "    \"net/http\"\n",
            "    \"os\"\n",
            ")\n",
            "\n",
            "var goCache = map[string]string{}\n",
            "// os.WriteFile(\"comment_fake.go\", nil, 0644)\n",
            "func SaveGo(k string, data []byte) {\n",
            "    _ = os.WriteFile(\"go-out.bin\", data, 0644)\n",
            "    goCache[k] = string(data)\n",
            "    _, _ = http.Post(\"https://api.example.com/go\", \"application/octet-stream\", nil)\n",
            "}\n",
        ),
    );

    let root = ws.path().to_str().unwrap();
    let (build_json, _) = parse_cli_json(&["build", "--json", "--root", root]);
    assert_eq!(build_json.get("ok").and_then(JsonVal::as_bool), Some(true));

    // Full `stores --json` across all four languages.
    let (stores_json, raw_len) = parse_cli_json(&["stores", "--json", "--root", root]);
    assert!(raw_len <= MAX_OUTPUT_BYTES);
    assert_eq!(stores_json.get("command").and_then(JsonVal::as_str), Some("stores"));
    let sinks = stores_json
        .get("sinks")
        .and_then(JsonVal::as_arr)
        .expect("sinks array");

    let has_sink = |file: &str, kind: &str| -> bool {
        sinks.iter().any(|s| {
            s.get("file").and_then(JsonVal::as_str) == Some(file)
                && s.get("kind").and_then(JsonVal::as_str) == Some(kind)
        })
    };

    // Disk writes across Rust, TS, Python, Go.
    assert!(has_sink("src/rust_sinks.rs", "disk-write"));
    assert!(has_sink("src/ts_sinks.ts", "disk-write"));
    assert!(has_sink("src/py_sinks.py", "disk-write"));
    assert!(has_sink("src/go_sinks.go", "disk-write"));

    // SQL / DB writes.
    assert!(has_sink("src/rust_sinks.rs", "db-write"));
    assert!(has_sink("src/ts_sinks.ts", "db-write"));
    assert!(has_sink("src/py_sinks.py", "db-write"));

    // In-memory state mutations.
    assert!(has_sink("src/rust_sinks.rs", "memory-store"));
    assert!(has_sink("src/ts_sinks.ts", "memory-store"));
    assert!(has_sink("src/py_sinks.py", "memory-store"));
    assert!(has_sink("src/go_sinks.go", "memory-store"));

    // Network and process sinks.
    assert!(has_sink("src/rust_sinks.rs", "process-exec"));
    assert!(has_sink("src/ts_sinks.ts", "network-write"));
    assert!(has_sink("src/py_sinks.py", "process-exec"));
    assert!(has_sink("src/go_sinks.go", "network-write"));

    // Fake sink calls inside comments must NEVER be reported.
    for s in sinks {
        let file = s.get("file").and_then(JsonVal::as_str).unwrap_or("");
        let line = s.get("line").and_then(JsonVal::as_usize).unwrap_or(0);
        let detail = s.get("detail").and_then(JsonVal::as_str).unwrap_or("");
        assert!(
            !detail.contains("comment_fake") && !detail.contains("comment_block_fake"),
            "commented sink leaked: {file}:{line} {detail}"
        );
        if file == "src/rust_sinks.rs" {
            assert_ne!(line, 8, "Rust line comment fake fs::write leaked");
            assert_ne!(line, 9, "Rust block comment fake Command::new leaked");
        }
        if file == "src/ts_sinks.ts" {
            assert_ne!(line, 4, "TS line comment fake writeFileSync leaked");
        }
        if file == "src/py_sinks.py" {
            assert_ne!(line, 5, "Python comment fake open() leaked");
        }
        if file == "src/go_sinks.go" {
            assert_ne!(line, 9, "Go comment fake os.WriteFile leaked");
        }
    }

    // `--sink disk-write --prefix src --direct-only` filters cleanly.
    let (disk_only, _) = parse_cli_json(&[
        "stores",
        "--sink",
        "disk-write",
        "--prefix",
        "src",
        "--direct-only",
        "--json",
        "--root",
        root,
    ]);
    assert_eq!(disk_only.get("sink").and_then(JsonVal::as_str), Some("disk-write"));
    assert_eq!(
        disk_only.get("includeWrappers").and_then(JsonVal::as_bool),
        Some(false)
    );
    let disk_sinks = disk_only.get("sinks").and_then(JsonVal::as_arr).unwrap();
    assert!(disk_sinks.len() >= 4);
    assert!(disk_sinks
        .iter()
        .all(|s| s.get("kind").and_then(JsonVal::as_str) == Some("disk-write")));
    assert!(disk_only
        .get("wrappers")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .is_empty());

    // Pagination via `--top` and `--offset`.
    let (paged, _) = parse_cli_json(&[
        "stores",
        "--sink",
        "disk-write",
        "--offset",
        "1",
        "--top",
        "2",
        "--json",
        "--root",
        root,
    ]);
    assert_eq!(paged.get("offset").and_then(JsonVal::as_usize), Some(1));
    assert_eq!(
        paged.get("sinks").and_then(JsonVal::as_arr).unwrap().len(),
        2
    );

    // Human output renders cleanly.
    let human = run_cli(&["stores", "--root", root]);
    assert!(human.status.success());
    let human_text = String::from_utf8_lossy(&human.stdout);
    assert!(human_text.contains("stores:"));
    assert!(human_text.contains("disk-write"));
}

#[test]
fn phase6_stores_transitive_wrapper_detection() {
    let ws = TempWorkspace::new("phase6-stores-wrappers");

    ws.write(
        "src/io.rs",
        concat!(
            "use std::fs;\n",
            "pub fn write_atomic(path: &str, payload: &str) {\n",
            "    let _ = fs::write(path, payload);\n",
            "}\n",
        ),
    );
    ws.write(
        "src/users.rs",
        concat!(
            "use crate::io::write_atomic;\n",
            "pub fn save_user(user_json: &str) {\n",
            "    write_atomic(\"users.json\", user_json);\n",
            "}\n",
        ),
    );
    ws.write(
        "src/api.rs",
        concat!(
            "use crate::users::save_user;\n",
            "pub fn create_account(req_body: &str) {\n",
            "    save_user(req_body);\n",
            "}\n",
        ),
    );
    ws.write("src/lib.rs", "pub mod api;\npub mod io;\npub mod users;\n");

    let root = ws.path().to_str().unwrap();
    let _ = parse_cli_json(&["build", "--json", "--root", root]);

    let (stores_json, _) = parse_cli_json(&[
        "stores",
        "--sink",
        "disk-write",
        "--json",
        "--root",
        root,
    ]);
    assert_eq!(
        stores_json.get("includeWrappers").and_then(JsonVal::as_bool),
        Some(true)
    );

    let wrappers = stores_json
        .get("wrappers")
        .and_then(JsonVal::as_arr)
        .expect("wrappers array");

    // `save_user` reaches `disk-write` via `write_atomic` with `confidence: "summary"`.
    let save_user_wrapper = wrappers
        .iter()
        .find(|w| w.get("function").and_then(JsonVal::as_str) == Some("save_user"))
        .expect("save_user wrapper must be reported");
    assert_eq!(
        save_user_wrapper.get("file").and_then(JsonVal::as_str),
        Some("src/users.rs")
    );
    assert_eq!(
        save_user_wrapper.get("kind").and_then(JsonVal::as_str),
        Some("disk-write")
    );
    assert_eq!(
        save_user_wrapper.get("confidence").and_then(JsonVal::as_str),
        Some("summary")
    );
    assert_eq!(
        save_user_wrapper.get("sinkFile").and_then(JsonVal::as_str),
        Some("src/io.rs")
    );
    let via_list: Vec<&str> = save_user_wrapper
        .get("via")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .iter()
        .filter_map(JsonVal::as_str)
        .collect();
    assert!(
        via_list.iter().any(|v| v.contains("write_atomic")),
        "expected write_atomic in via chain, got {via_list:?}"
    );

    // Transitive 2-hop wrapper `create_account` -> `save_user` -> `write_atomic`.
    let create_account_wrapper = wrappers
        .iter()
        .find(|w| w.get("function").and_then(JsonVal::as_str) == Some("create_account"))
        .expect("create_account transitive wrapper must be reported");
    assert_eq!(
        create_account_wrapper
            .get("confidence")
            .and_then(JsonVal::as_str),
        Some("summary")
    );
    assert_eq!(
        create_account_wrapper.get("hop").and_then(JsonVal::as_usize),
        Some(2)
    );

    // `--direct-only` suppresses wrappers while keeping direct sink in `src/io.rs`.
    let (direct_only, _) = parse_cli_json(&[
        "stores",
        "--sink",
        "disk-write",
        "--direct-only",
        "--json",
        "--root",
        root,
    ]);
    assert!(direct_only
        .get("wrappers")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .is_empty());
    assert_eq!(
        direct_only.get("sinkCount").and_then(JsonVal::as_usize),
        Some(1)
    );
}

#[test]
fn phase6_dataflow_multifile_chain_cycles_and_budget_compaction() {
    let ws = TempWorkspace::new("phase6-dataflow-chain");

    ws.write(
        "src/lib.rs",
        "pub mod cycle_a;\npub mod cycle_b;\npub mod handler;\npub mod persist;\npub mod transform;\n",
    );
    ws.write(
        "src/handler.rs",
        concat!(
            "use crate::transform::transform;\n",
            "pub fn handler(req: &str) {\n",
            "    let mode = std::env::var(\"APP_MODE\").unwrap_or_default();\n",
            "    let combined = req;\n",
            "    let _ = mode;\n",
            "    transform(combined);\n",
            "}\n",
        ),
    );
    ws.write(
        "src/transform.rs",
        concat!(
            "use crate::persist::persist;\n",
            "pub fn transform(data: &str) {\n",
            "    let normalized = data;\n",
            "    persist(normalized);\n",
            "}\n",
        ),
    );
    ws.write(
        "src/persist.rs",
        concat!(
            "use std::collections::HashMap;\n",
            "use std::fs;\n",
            "use std::sync::{LazyLock, Mutex};\n",
            "\n",
            "static MEM_STORE: LazyLock<Mutex<HashMap<String, String>>> = LazyLock::new(|| Mutex::new(HashMap::new()));\n",
            "\n",
            "pub fn persist(payload: &str) {\n",
            "    let _ = fs::write(\"records.json\", payload);\n",
            "    MEM_STORE.lock().unwrap().insert(\"latest\".to_string(), payload.to_string());\n",
            "}\n",
        ),
    );
    // Mutually recursive cycle to verify cycle termination.
    ws.write(
        "src/cycle_a.rs",
        concat!(
            "use crate::cycle_b::pong;\n",
            "pub fn ping(x: &str) {\n",
            "    pong(x);\n",
            "}\n",
        ),
    );
    ws.write(
        "src/cycle_b.rs",
        concat!(
            "use crate::cycle_a::ping;\n",
            "pub fn pong(x: &str) {\n",
            "    ping(x);\n",
            "}\n",
        ),
    );

    let root = ws.path().to_str().unwrap();
    let _ = parse_cli_json(&["build", "--json", "--root", root]);

    // 1. Forward trace (`--direction out`) from `handler` reaches `transform`, `persist`, disk-write, and memory-store.
    let (fwd, fwd_raw) = parse_cli_json(&[
        "dataflow",
        "handler",
        "--direction",
        "out",
        "--depth",
        "5",
        "--json",
        "--root",
        root,
    ]);
    assert!(fwd_raw <= MAX_OUTPUT_BYTES);
    assert_eq!(fwd.get("command").and_then(JsonVal::as_str), Some("dataflow"));
    assert_eq!(fwd.get("direction").and_then(JsonVal::as_str), Some("out"));
    assert_eq!(fwd.get("found").and_then(JsonVal::as_bool), Some(true));

    let fwd_hops = fwd.get("forward").and_then(JsonVal::as_arr).unwrap();
    let fwd_fns: Vec<&str> = fwd_hops
        .iter()
        .filter_map(|h| h.get("function").and_then(JsonVal::as_str))
        .collect();
    assert!(fwd_fns.contains(&"transform"), "expected transform in forward hops: {fwd_fns:?}");
    assert!(fwd_fns.contains(&"persist"), "expected persist in forward hops: {fwd_fns:?}");

    let fwd_sinks = fwd.get("sinks").and_then(JsonVal::as_arr).unwrap();
    assert!(
        fwd_sinks
            .iter()
            .any(|s| s.get("kind").and_then(JsonVal::as_str) == Some("disk-write")),
        "expected disk-write sink from handler forward trace"
    );
    assert!(
        fwd_sinks
            .iter()
            .any(|s| s.get("kind").and_then(JsonVal::as_str) == Some("memory-store")),
        "expected memory-store sink from handler forward trace"
    );
    assert!(fwd.get("backward").and_then(JsonVal::as_arr).unwrap().is_empty());

    // 2. Backward trace (`--direction in`) from `persist` reaches `transform`, `handler`, and `env-read` source.
    let (bwd, bwd_raw) = parse_cli_json(&[
        "dataflow",
        "persist",
        "--direction",
        "in",
        "--depth",
        "5",
        "--json",
        "--root",
        root,
    ]);
    assert!(bwd_raw <= MAX_OUTPUT_BYTES);
    assert_eq!(bwd.get("direction").and_then(JsonVal::as_str), Some("in"));
    assert_eq!(bwd.get("found").and_then(JsonVal::as_bool), Some(true));

    let bwd_hops = bwd.get("backward").and_then(JsonVal::as_arr).unwrap();
    let bwd_fns: Vec<&str> = bwd_hops
        .iter()
        .filter_map(|h| h.get("function").and_then(JsonVal::as_str))
        .collect();
    assert!(bwd_fns.contains(&"transform"), "expected transform in backward hops: {bwd_fns:?}");
    assert!(bwd_fns.contains(&"handler"), "expected handler in backward hops: {bwd_fns:?}");

    let bwd_sources = bwd.get("sources").and_then(JsonVal::as_arr).unwrap();
    assert!(
        bwd_sources
            .iter()
            .any(|s| s.get("kind").and_then(JsonVal::as_str) == Some("env-read")),
        "expected env-read source in backward trace of persist"
    );
    assert!(bwd.get("forward").and_then(JsonVal::as_arr).unwrap().is_empty());

    // 3. `--file` disambiguation + human output.
    let (scoped, _) = parse_cli_json(&[
        "dataflow",
        "transform",
        "--file",
        "src/transform.rs",
        "--direction",
        "both",
        "--json",
        "--root",
        root,
    ]);
    assert_eq!(
        scoped.get("file").and_then(JsonVal::as_str),
        Some("src/transform.rs")
    );
    assert_eq!(scoped.get("found").and_then(JsonVal::as_bool), Some(true));

    let human = run_cli(&["dataflow", "handler", "--direction", "out", "--root", root]);
    assert!(human.status.success());
    let human_text = String::from_utf8_lossy(&human.stdout);
    assert!(human_text.contains("dataflow(handler"));
    assert!(human_text.contains("disk-write"));

    // 4. Cycle termination on mutually recursive `ping` <-> `pong`.
    let (cyc, cyc_raw) = parse_cli_json(&[
        "dataflow",
        "ping",
        "--direction",
        "both",
        "--depth",
        "10",
        "--json",
        "--root",
        root,
    ]);
    assert!(cyc_raw <= MAX_OUTPUT_BYTES);
    assert_eq!(cyc.get("ok").and_then(JsonVal::as_bool), Some(true));
    assert_eq!(cyc.get("found").and_then(JsonVal::as_bool), Some(true));
    assert!(cyc
        .get("forward")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .iter()
        .any(|h| h.get("function").and_then(JsonVal::as_str) == Some("pong")));

    // 5. Large fan-out enforces `<= 8192`-byte JSON compaction and supports `--out`.
    let big_ws = TempWorkspace::new("phase6-dataflow-budget");
    let mut big_src = String::from("use std::fs;\npub fn fanout_root(x: &str) {\n");
    for i in 0..120 {
        big_src.push_str(&format!("    sink_fn_{i:03}(x);\n"));
    }
    big_src.push_str("}\n");
    for i in 0..120 {
        big_src.push_str(&format!(
            "pub fn sink_fn_{i:03}(x: &str) {{ let _ = fs::write(\"out_{i:03}.txt\", x); }}\n"
        ));
    }
    big_ws.write("src/big.rs", &big_src);
    let big_root = big_ws.path().to_str().unwrap();
    let _ = parse_cli_json(&["build", "--json", "--root", big_root]);

    let (big_stores, big_stores_raw) = parse_cli_json(&[
        "stores",
        "--json",
        "--out",
        "reports/full-stores.json",
        "--root",
        big_root,
    ]);
    assert!(
        big_stores_raw <= MAX_OUTPUT_BYTES,
        "stores JSON exceeded 8192 bytes: {}",
        big_stores_raw
    );
    assert_eq!(
        big_stores.get("truncated").and_then(JsonVal::as_bool),
        Some(true)
    );
    assert!(big_ws.path().join("reports/full-stores.json").is_file());

    let (big_df, big_df_raw) = parse_cli_json(&[
        "dataflow",
        "fanout_root",
        "--direction",
        "out",
        "--json",
        "--root",
        big_root,
    ]);
    assert!(
        big_df_raw <= MAX_OUTPUT_BYTES,
        "dataflow JSON exceeded 8192 bytes: {}",
        big_df_raw
    );
    assert_eq!(
        big_df.get("truncated").and_then(JsonVal::as_bool),
        Some(true)
    );
}

#[test]
fn phase6_incremental_cache_and_legacy_v1_compat() {
    let ws = TempWorkspace::new("phase6-cache-and-legacy");
    ws.write(
        "src/store.rs",
        concat!(
            "use std::fs;\n",
            "pub fn write_item(data: &str) {\n",
            "    let _ = fs::write(\"item.txt\", data);\n",
            "}\n",
        ),
    );
    ws.write(
        "src/caller.rs",
        concat!(
            "use crate::store::write_item;\n",
            "pub fn run(input: &str) {\n",
            "    write_item(input);\n",
            "}\n",
        ),
    );
    ws.write("src/lib.rs", "pub mod caller;\npub mod store;\n");

    let root = ws.path().to_str().unwrap();
    let _ = parse_cli_json(&["build", "--json", "--root", root]);

    let (stores_first, _) = parse_cli_json(&["stores", "--json", "--root", root]);
    assert_eq!(
        stores_first.get("sinkCount").and_then(JsonVal::as_usize),
        Some(1)
    );
    assert_eq!(
        stores_first.get("wrapperCount").and_then(JsonVal::as_usize),
        Some(1)
    );

    // Second incremental build with no file changes must preserve cached summaries & sinks.
    let (rebuild, _) = parse_cli_json(&["build", "--json", "--root", root]);
    assert_eq!(rebuild.get("ok").and_then(JsonVal::as_bool), Some(true));
    let (stores_cached, _) = parse_cli_json(&["stores", "--json", "--root", root]);
    assert_eq!(
        stores_cached.get("sinkCount").and_then(JsonVal::as_usize),
        Some(1)
    );
    assert_eq!(
        stores_cached.get("wrapperCount").and_then(JsonVal::as_usize),
        Some(1)
    );

    // Modifying one file + `--refresh` updates its sinks while preserving unchanged files.
    ws.write(
        "src/caller.rs",
        concat!(
            "use std::process::Command;\n",
            "use crate::store::write_item;\n",
            "pub fn run(input: &str) {\n",
            "    let _ = Command::new(\"echo\").arg(input);\n",
            "    write_item(input);\n",
            "}\n",
        ),
    );
    let (stores_refreshed, _) = parse_cli_json(&["stores", "--refresh", "--json", "--root", root]);
    let refreshed_sinks = stores_refreshed
        .get("sinks")
        .and_then(JsonVal::as_arr)
        .unwrap();
    assert!(refreshed_sinks
        .iter()
        .any(|s| s.get("kind").and_then(JsonVal::as_str) == Some("disk-write")));
    assert!(refreshed_sinks
        .iter()
        .any(|s| s.get("kind").and_then(JsonVal::as_str) == Some("process-exec")));

    // Backward-compatible load of older v1 `.crew/graph.json` without `functions`/`sinks` fields.
    let legacy_ws = TempWorkspace::new("phase6-legacy-v1");
    legacy_ws.write("src/app.rs", "pub fn hello() {}\n");
    let legacy_json_str = concat!(
        "{",
        "\"schema\":\"crew.code-graph.v1\",",
        "\"version\":\"0.1.0\",",
        "\"owner\":\"crew-graph\",",
        "\"builtAt\":1,",
        "\"nodes\":[{\"file\":\"src/app.rs\",\"language\":\"rust\",\"sizeBytes\":18,\"isTest\":false,\"inDegree\":0,\"outDegree\":0}],",
        "\"edges\":[],",
        "\"fileCache\":{\"src/app.rs\":{\"mtimeSecs\":1,\"sizeBytes\":18,\"language\":\"rust\",\"imports\":[],\"exports\":[\"hello\"],\"definitions\":[],\"references\":[]}},",
        "\"symbols\":{},",
        "\"stats\":{\"nodeCount\":1,\"edgeCount\":0,\"cycleCount\":0,\"symbolCount\":0}",
        "}\n",
    );
    let legacy_parsed = parse_json(legacy_json_str).expect("parse legacy v1 json");
    let legacy_graph = CodeGraph::from_json_val(&legacy_parsed).expect("deserialize legacy v1 graph");
    assert!(legacy_graph.file_cache["src/app.rs"].functions.is_empty());
    assert!(legacy_graph.file_cache["src/app.rs"].sinks.is_empty());
    legacy_ws.write(GRAPH_REL_PATH, legacy_json_str);
    let legacy_root = legacy_ws.path().to_str().unwrap();

    let (legacy_stores, _) = parse_cli_json(&["stores", "--json", "--root", legacy_root]);
    assert_eq!(legacy_stores.get("ok").and_then(JsonVal::as_bool), Some(true));
    assert_eq!(
        legacy_stores.get("sinkCount").and_then(JsonVal::as_usize),
        Some(0)
    );
    assert_eq!(
        legacy_stores.get("wrapperCount").and_then(JsonVal::as_usize),
        Some(0)
    );

    let (legacy_df, _) = parse_cli_json(&["dataflow", "hello", "--json", "--root", legacy_root]);
    assert_eq!(legacy_df.get("ok").and_then(JsonVal::as_bool), Some(true));
    assert_eq!(legacy_df.get("found").and_then(JsonVal::as_bool), Some(false));
}

#[test]
fn split_cache_lean_graph_worktree_ignores_and_walk_limit_flags() {
    let ws = TempWorkspace::new("split-cache-and-limits");
    ws.write(
        "src/core.ts",
        "export function computeAnswer(x: number): number { return x * 2; }\n",
    );
    ws.write(
        "src/app.ts",
        "import { computeAnswer } from './core';\nexport function runApp() { return computeAnswer(21); }\n",
    );
    // Worktree and agent harness directories with NO `.gitignore` must be ignored.
    ws.write(".claude/worktrees/wt1/src/core.ts", "export const dup = 1;\n");
    ws.write(".codex/agent/helper.py", "def dup(): pass\n");
    ws.write(".cursor/rules/check.ts", "export const dup = 2;\n");
    ws.write(".gemini/scratch/tmp.rs", "pub fn dup() {}\n");
    ws.write(".grok/cache/x.js", "export const dup = 3;\n");
    ws.write(".worktrees/wt2/src/core.ts", "export const dup = 4;\n");
    ws.write("worktrees/wt3/src/core.ts", "export const dup = 5;\n");

    let root = ws.path().to_str().unwrap();
    let (build_json, _) = parse_cli_json(&["build", "--owner", "crew-flashmob", "--json", "--root", root]);
    assert_eq!(build_json.get("nodeCount").and_then(JsonVal::as_usize), Some(2));
    assert_eq!(build_json.get("cachePath").and_then(JsonVal::as_str), Some(GRAPH_CACHE_REL_PATH));
    assert_eq!(
        build_json
            .get("walk")
            .and_then(|w| w.get("skippedOverLimit"))
            .and_then(JsonVal::as_usize),
        Some(0)
    );
    assert_eq!(
        build_json
            .get("walk")
            .and_then(|w| w.get("truncatedByBytes"))
            .and_then(JsonVal::as_bool),
        Some(false)
    );

    // 1. Verify `.crew/graph.json` is lean (no inline `fileCache` or `symbols`) and backward-compatible.
    let graph_path = ws.path().join(GRAPH_REL_PATH);
    let cache_path = ws.path().join(GRAPH_CACHE_REL_PATH);
    assert!(graph_path.is_file());
    assert!(cache_path.is_file());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let gmode = fs::symlink_metadata(&graph_path).unwrap().permissions().mode() & 0o777;
        let cmode = fs::symlink_metadata(&cache_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(gmode, 0o600);
        assert_eq!(cmode, 0o600);
    }

    let graph_val = parse_json(&fs::read_to_string(&graph_path).unwrap()).unwrap();
    let gobj = graph_val.as_obj().unwrap();
    assert_eq!(gobj.get("schema").and_then(JsonVal::as_str), Some("crew.code-graph.v1"));
    assert_eq!(gobj.get("owner").and_then(JsonVal::as_str), Some("crew-flashmob"));
    assert!(gobj.contains_key("version"));
    assert!(gobj.contains_key("nodes"));
    assert!(gobj.contains_key("edges"));
    assert!(gobj.contains_key("stats"));
    assert!(!gobj.contains_key("fileCache"), "lean graph.json must not inline fileCache");
    assert!(!gobj.contains_key("symbols"), "lean graph.json must not inline symbols");
    assert_eq!(
        gobj.get("cachePath").and_then(JsonVal::as_str),
        Some(GRAPH_CACHE_REL_PATH)
    );

    let cache_val = parse_json(&fs::read_to_string(&cache_path).unwrap()).unwrap();
    assert_eq!(
        cache_val.get("schema").and_then(JsonVal::as_str),
        Some(GRAPH_CACHE_SCHEMA)
    );
    assert_eq!(
        cache_val
            .get("fileCache")
            .and_then(JsonVal::as_obj)
            .map(BTreeMap::len),
        Some(2)
    );

    // 2. Structural queries (`stats`, `deps`) and cache-hydrated queries (`symbol`, `outline`) work seamlessly.
    let (stats_json, _) = parse_cli_json(&["stats", "--json", "--root", root]);
    assert_eq!(stats_json.get("nodeCount").and_then(JsonVal::as_usize), Some(2));
    assert!(
        stats_json
            .get("symbolCount")
            .and_then(JsonVal::as_usize)
            .unwrap_or(0)
            >= 2
    );

    let (sym_json, _) = parse_cli_json(&["symbol", "computeAnswer", "--json", "--root", root]);
    assert!(sym_json
        .get("definitions")
        .and_then(JsonVal::as_arr)
        .is_some_and(|arr| arr.iter().any(|d| d.get("file").and_then(JsonVal::as_str) == Some("src/core.ts"))));
    assert!(sym_json
        .get("referencedIn")
        .and_then(JsonVal::as_arr)
        .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some("src/app.ts"))));

    let (outline_json, _) = parse_cli_json(&["outline", "src/app.ts", "--json", "--root", root]);
    assert_eq!(outline_json.get("found").and_then(JsonVal::as_bool), Some(true));
    assert!(outline_json
        .get("definitions")
        .and_then(JsonVal::as_arr)
        .is_some_and(|arr| arr.iter().any(|d| d.get("name").and_then(JsonVal::as_str) == Some("runApp"))));

    // 3. Deleting `.crew/graph-cache.json` causes cache-requiring queries to rebuild transparently.
    fs::remove_file(&cache_path).unwrap();
    let (sym_after_del, _) = parse_cli_json(&["symbol", "computeAnswer", "--json", "--root", root]);
    assert!(sym_after_del
        .get("definitions")
        .and_then(JsonVal::as_arr)
        .is_some_and(|arr| arr.iter().any(|d| d.get("file").and_then(JsonVal::as_str) == Some("src/core.ts"))));
    assert!(cache_path.is_file(), "sibling graph-cache.json should be restored on rebuild");

    // 4. `--out .crew/graph-cache.json` must be rejected.
    let bad_out = run_cli(&["stats", "--json", "--out", GRAPH_CACHE_REL_PATH, "--root", root]);
    assert!(!bad_out.status.success());

    // 5. `--max-files` and `--max-bytes` flags enforce custom limits and reject 0.
    let (capped_files, _) = parse_cli_json(&[
        "build",
        "--force",
        "--max-files",
        "1",
        "--json",
        "--root",
        root,
    ]);
    assert_eq!(capped_files.get("nodeCount").and_then(JsonVal::as_usize), Some(1));
    assert_eq!(
        capped_files
            .get("walk")
            .and_then(|w| w.get("truncatedByMaxFiles"))
            .and_then(JsonVal::as_bool),
        Some(true)
    );
    assert_eq!(
        capped_files
            .get("walk")
            .and_then(|w| w.get("skippedOverLimit"))
            .and_then(JsonVal::as_usize),
        Some(1)
    );

    let (capped_bytes, _) = parse_cli_json(&[
        "build",
        "--force",
        "--max-bytes=85",
        "--json",
        "--root",
        root,
    ]);
    assert_eq!(capped_bytes.get("nodeCount").and_then(JsonVal::as_usize), Some(1));
    assert_eq!(
        capped_bytes
            .get("walk")
            .and_then(|w| w.get("truncatedByBytes"))
            .and_then(JsonVal::as_bool),
        Some(true)
    );

    assert!(parse_cli_args(&["build", "--max-file-bytes", "0"]).is_err());
    assert!(parse_cli_args(&["build", "--max-bytes", "0"]).is_err());
    assert!(parse_cli_args(&["build", "--max-files", "0"]).is_err());

    // 5b. A ~1 MiB formatted source file is indexed by default (2 MiB cap) and skipped when
    // `--max-file-bytes` is lowered beneath its size.
    let big_ws = TempWorkspace::new("large-single-file");
    let mut big_py = String::with_capacity(1_100_000);
    big_py.push_str("def big_entry():\n    return 1\n");
    for i in 0..35_000usize {
        big_py.push_str(&format!("def helper_{i:05}(): return {i}\n"));
    }
    assert!(big_py.len() > 1024 * 1024 && big_py.len() < 2 * 1024 * 1024);
    big_ws.write("app.py", &big_py);
    let big_root = big_ws.path().to_str().unwrap();

    let (big_default, _) = parse_cli_json(&["build", "--force", "--json", "--root", big_root]);
    assert_eq!(big_default.get("nodeCount").and_then(JsonVal::as_usize), Some(1));
    assert_eq!(
        big_default
            .get("walk")
            .and_then(|w| w.get("skippedOversized"))
            .and_then(JsonVal::as_usize),
        Some(0)
    );

    let (big_capped, _) = parse_cli_json(&[
        "build",
        "--force",
        "--max-file-bytes",
        "524288",
        "--json",
        "--root",
        big_root,
    ]);
    assert_eq!(big_capped.get("nodeCount").and_then(JsonVal::as_usize), Some(0));
    assert_eq!(
        big_capped
            .get("walk")
            .and_then(|w| w.get("skippedOversized"))
            .and_then(JsonVal::as_usize),
        Some(1)
    );
    // Verify structured oversized diagnostic report + warnings with line count, classification, and hint.
    let skipped_reports = big_capped
        .get("skippedOversizedFiles")
        .and_then(JsonVal::as_arr)
        .expect("skippedOversizedFiles report array");
    assert_eq!(skipped_reports.len(), 1);
    let rep = &skipped_reports[0];
    assert_eq!(rep.get("file").and_then(JsonVal::as_str), Some("app.py"));
    assert_eq!(rep.get("lines").and_then(JsonVal::as_usize), Some(35_002));
    assert_eq!(
        rep.get("classification").and_then(JsonVal::as_str),
        Some("pure-code")
    );
    assert_eq!(rep.get("codePct").and_then(JsonVal::as_u64), Some(100));
    assert_eq!(rep.get("dataPct").and_then(JsonVal::as_u64), Some(0));
    assert!(rep
        .get("hint")
        .and_then(JsonVal::as_str)
        .is_some_and(|h| h.contains("--max-file-bytes")));
    assert!(big_capped
        .get("warnings")
        .and_then(JsonVal::as_arr)
        .is_some_and(|w| !w.is_empty()));

    // Human build output also prints actionable oversized warning with line count and classification.
    let big_human = run_cli(&[
        "build",
        "--force",
        "--max-file-bytes",
        "524288",
        "--root",
        big_root,
    ]);
    assert!(big_human.status.success());
    let big_human_out = String::from_utf8_lossy(&big_human.stdout);
    assert!(big_human_out.contains("warning: skipped 1 oversized file(s)"));
    assert!(big_human_out.contains("35002 lines"));
    assert!(big_human_out.contains("pure-code"));
    assert!(big_human_out.contains("--max-file-bytes"));

    // 5c. A file whose raw size exceeds `--max-file-bytes` because of embedded base64/JSON data
    // has its data stripped and its code portion analyzed seamlessly (with exact line numbers).
    let emb_ws = TempWorkspace::new("embedded-data-code-only");
    emb_ws.write("src/helper.ts", "export function renderAsset(x: string) { return x.length; }\n");
    let mut emb_js = String::new();
    emb_js.push_str("import { renderAsset } from './helper';\n");
    emb_js.push_str("export const HUGE_B64 = \"");
    emb_js.push_str(&"B".repeat(40_000));
    emb_js.push_str("\";\n");
    emb_js.push_str("export const FIXTURES = [\n");
    for i in 0..800usize {
        emb_js.push_str(&format!("  {{\"idx\": {i}, \"val\": \"row_{i:04}\"}},\n"));
    }
    emb_js.push_str("];\n");
    emb_js.push_str("export function drawAsset() {\n  return renderAsset(HUGE_B64);\n}\n");
    assert!(emb_js.len() > 60_000);
    emb_ws.write("src/app.ts", &emb_js);
    let emb_root = emb_ws.path().to_str().unwrap();

    // Limit is 16 KiB (< 60 KiB raw file), yet code portion is ~1 KiB -> indexed cleanly!
    let (emb_build, _) = parse_cli_json(&[
        "build",
        "--force",
        "--max-file-bytes",
        "16384",
        "--json",
        "--root",
        emb_root,
    ]);
    assert_eq!(emb_build.get("nodeCount").and_then(JsonVal::as_usize), Some(2));
    assert_eq!(emb_build.get("edgeCount").and_then(JsonVal::as_usize), Some(1));
    assert_eq!(
        emb_build
            .get("walk")
            .and_then(|w| w.get("skippedOversized"))
            .and_then(JsonVal::as_usize),
        Some(0)
    );
    assert_eq!(
        emb_build
            .get("walk")
            .and_then(|w| w.get("strippedEmbeddedDataFiles"))
            .and_then(JsonVal::as_usize),
        Some(1)
    );
    let (emb_sym, _) = parse_cli_json(&["symbol", "drawAsset", "--json", "--root", emb_root]);
    let emb_defs = emb_sym.get("definitions").and_then(JsonVal::as_arr).unwrap();
    assert_eq!(emb_defs.len(), 1);
    // Line 1: import, line 2: HUGE_B64, line 3: FIXTURES=[, lines 4..=803: 800 rows, line 804: ];, line 805: drawAsset
    assert_eq!(emb_defs[0].get("line").and_then(JsonVal::as_usize), Some(805));

    // 6. Symlinked `.crew/graph-cache.json` must be refused fail-closed.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let outside = TempWorkspace::new("outside-cache-symlink");
        outside.write("victim.json", "{}");
        fs::remove_file(&cache_path).unwrap();
        symlink(
            outside.path().join("victim.json"),
            ws.path().join(GRAPH_DIR_NAME).join(GRAPH_CACHE_FILE_NAME),
        )
        .unwrap();
        let sym_err = run_cli(&["symbol", "computeAnswer", "--json", "--root", root]);
        assert!(!sym_err.status.success());
        let err_json = parse_json(String::from_utf8_lossy(&sym_err.stdout).trim()).unwrap();
        assert_eq!(
            err_json
                .get("error")
                .and_then(|e| e.get("code"))
                .and_then(JsonVal::as_str),
            Some("symlink_refused")
        );
    }
}

#[test]
fn parallel_build_is_deterministic_across_worker_counts() {
    let ws = TempWorkspace::new("parallel-build-determinism");
    ws.write(
        "src/core.ts",
        "export function baseOp(x: number) { return x + 1; }\n",
    );
    for i in 0..32usize {
        let prev = if i == 0 {
            "./core".to_string()
        } else {
            format!("./mod_{:02}", i - 1)
        };
        let prev_fn = if i == 0 {
            "baseOp".to_string()
        } else {
            format!("fn_{:02}", i - 1)
        };
        ws.write(
            &format!("src/mod_{i:02}.ts"),
            &format!(
                "import {{ {prev_fn} }} from '{prev}';\n\
                 export function fn_{i:02}(v: number) {{\n\
                     const next = {prev_fn}(v);\n\
                     if (next > {i}) {{\n\
                         process.env.DEBUG_MODE;\n\
                     }}\n\
                     return next;\n\
                 }}\n"
            ),
        );
    }
    let root = ws.path().to_str().unwrap();

    // Run a quick build first so `.crew` exists identically for both `--jobs 1` and `-j 8`.
    let _ = parse_cli_json(&["build", "--json", "--root", root]);

    let (b1, _) = parse_cli_json(&[
        "build", "--force", "--jobs", "1", "--json", "--root", root,
    ]);
    assert_eq!(b1.get("nodeCount").and_then(JsonVal::as_usize), Some(33));
    assert_eq!(b1.get("edgeCount").and_then(JsonVal::as_usize), Some(32));
    let mut g1 = parse_json(&fs::read_to_string(ws.path().join(".crew/graph.json")).unwrap()).unwrap();
    let mut c1 =
        parse_json(&fs::read_to_string(ws.path().join(".crew/graph-cache.json")).unwrap()).unwrap();
    if let Some(obj) = g1.as_obj_mut() {
        obj.remove("builtAt");
    }
    if let Some(obj) = c1.as_obj_mut() {
        obj.remove("builtAt");
    }

    let (b8, _) = parse_cli_json(&[
        "build", "--force", "-j", "8", "--json", "--root", root,
    ]);
    assert_eq!(b8.get("nodeCount").and_then(JsonVal::as_usize), Some(33));
    assert_eq!(b8.get("edgeCount").and_then(JsonVal::as_usize), Some(32));
    let mut g8 = parse_json(&fs::read_to_string(ws.path().join(".crew/graph.json")).unwrap()).unwrap();
    let mut c8 =
        parse_json(&fs::read_to_string(ws.path().join(".crew/graph-cache.json")).unwrap()).unwrap();
    if let Some(obj) = g8.as_obj_mut() {
        obj.remove("builtAt");
    }
    if let Some(obj) = c8.as_obj_mut() {
        obj.remove("builtAt");
    }

    assert_eq!(g1.to_compact_string(), g8.to_compact_string());
    assert_eq!(c1.to_compact_string(), c8.to_compact_string());

    // `--jobs 0` must fail with usage error (exit code 2).
    let bad = run_cli(&["build", "--jobs", "0", "--root", root]);
    assert_eq!(bad.status.code(), Some(2));
}

#[test]
fn paths_only_and_null_modes_compose_cleanly_for_pipelines() {
    let ws = TempWorkspace::new("paths-only-and-null");
    ws.write(
        "src/auth.ts",
        "export function verifyToken(tok: string) { return tok.length > 0; }\n",
    );
    ws.write(
        "src/api.ts",
        "import { verifyToken } from './auth';\nexport function handleApi(t: string) { return verifyToken(t); }\n",
    );
    ws.write(
        "src/routes.ts",
        "import { handleApi } from './api';\nexport function route(t: string) { return handleApi(t); }\n",
    );
    ws.write(
        "src/unrelated.ts",
        "export function noop() { return 1; }\n",
    );
    let root = ws.path().to_str().unwrap();

    let (build, _) = parse_cli_json(&["build", "--json", "--root", root]);
    assert_eq!(build.get("nodeCount").and_then(JsonVal::as_usize), Some(4));

    // 1. `--paths-only` on `blast-radius --direction upstream` emits exact newline-separated dependents.
    let br_paths = run_cli(&[
        "blast-radius",
        "src/auth.ts",
        "--direction",
        "upstream",
        "--paths-only",
        "--root",
        root,
    ]);
    assert!(br_paths.status.success());
    let br_out = String::from_utf8(br_paths.stdout).unwrap();
    assert_eq!(br_out, "src/api.ts\nsrc/routes.ts\n");

    // 2. `--null` / `-0` emits exact NUL-terminated bytes with no trailing newline.
    let br_null = run_cli(&[
        "blast-radius",
        "src/auth.ts",
        "--direction",
        "upstream",
        "-0",
        "--root",
        root,
    ]);
    assert!(br_null.status.success());
    assert_eq!(br_null.stdout, b"src/api.ts\0src/routes.ts\0");

    // 3. `--paths-only` with `--top 1` caps the output cleanly.
    let br_top1 = run_cli(&[
        "blast-radius",
        "src/auth.ts",
        "--direction",
        "upstream",
        "--paths-only",
        "--top",
        "1",
        "--root",
        root,
    ]);
    assert!(br_top1.status.success());
    assert_eq!(String::from_utf8(br_top1.stdout).unwrap(), "src/api.ts\n");

    // 4. Zero results emit 0 bytes (no empty line for xargs).
    let empty_paths = run_cli(&[
        "rdeps",
        "src/unrelated.ts",
        "--paths-only",
        "--root",
        root,
    ]);
    assert!(empty_paths.status.success());
    assert!(empty_paths.stdout.is_empty());

    let empty_null = run_cli(&["rdeps", "src/unrelated.ts", "--null", "--root", root]);
    assert!(empty_null.status.success());
    assert!(empty_null.stdout.is_empty());

    // 5. `subgraph --paths-only` includes the seed plus its neighborhood.
    let sub_paths = run_cli(&[
        "subgraph",
        "src/auth.ts",
        "--depth",
        "2",
        "--paths-only",
        "--root",
        root,
    ]);
    assert!(sub_paths.status.success());
    let sub_lines: Vec<&str> = std::str::from_utf8(&sub_paths.stdout)
        .unwrap()
        .lines()
        .collect();
    assert_eq!(sub_lines, vec!["src/api.ts", "src/auth.ts", "src/routes.ts"]);

    // 6. Usage errors: `--paths-only` + `--json`, and unsupported commands (`stats`, `build`).
    let conflict = run_cli(&[
        "rdeps",
        "src/auth.ts",
        "--paths-only",
        "--json",
        "--root",
        root,
    ]);
    assert_eq!(conflict.status.code(), Some(2));

    let unsupported = run_cli(&["stats", "--paths-only", "--root", root]);
    assert_eq!(unsupported.status.code(), Some(2));
}

#[test]
fn match_command_supports_metavariables_blast_radius_scoping_batch_and_budget() {
    let ws = TempWorkspace::new("structural-match-e2e");
    ws.write(
        "src/auth.ts",
        "export function verifyToken(tok: string) {\n\
             // verifyToken(ignoredComment)\n\
             const doc = \"verifyToken(ignoredString)\";\n\
             return tok.length > 0;\n\
         }\n",
    );
    ws.write(
        "src/api.ts",
        "import { verifyToken } from './auth';\n\
         export function authorizeRequest(req: any) {\n\
             const ok = verifyToken(\n\
                 req.headers[\"authorization\"]\n\
             );\n\
             return ok && fetch(req.url, { method: \"POST\" });\n\
         }\n",
    );
    ws.write(
        "src/admin.ts",
        "import { authorizeRequest } from './api';\n\
         export function runAdmin(req: any, cb: any) {\n\
             if (cb && cb()) {\n\
                 fetch(req.url);\n\
             }\n\
             return authorizeRequest(req);\n\
         }\n",
    );
    ws.write(
        "src/unrelated.ts",
        "export function fakeCaller(x: string) {\n\
             return verifyToken(x);\n\
         }\n",
    );
    ws.write(
        "tests/api.test.ts",
        "import { authorizeRequest } from '../src/api';\n\
         export function testAuth() {\n\
             return verifyToken(\"test-tok\") && authorizeRequest({});\n\
         }\n",
    );
    ws.write(
        "src/panel.vue",
        "<template><div>verifyToken(inTemplate)</div></template>\n\
         <script setup lang=\"ts\">\n\
         import { verifyToken } from './auth';\n\
         function onMount(tok: string) {\n\
             return verifyToken(tok);\n\
         }\n\
         </script>\n",
    );
    let root = ws.path().to_str().unwrap();

    let (build, _) = parse_cli_json(&["build", "--json", "--root", root]);
    assert_eq!(build.get("nodeCount").and_then(JsonVal::as_usize), Some(6));

    // 1. Repo-wide match ignores comments, strings, and Vue template markup; attributes enclosing functions.
    let (all_hits, _) = parse_cli_json(&[
        "match",
        "verifyToken($TOK)",
        "--exclude-tests",
        "--json",
        "--root",
        root,
    ]);
    assert_eq!(
        all_hits.get("totalMatches").and_then(JsonVal::as_usize),
        Some(4) // definition in auth.ts + calls in api.ts, panel.vue, unrelated.ts
    );

    // 2. Graph-scoped `--in-blast-radius src/auth.ts --direction upstream` excludes `src/unrelated.ts`!
    let (scoped, _) = parse_cli_json(&[
        "match",
        "verifyToken($TOK)",
        "--in-blast-radius",
        "src/auth.ts",
        "--direction",
        "upstream",
        "--depth",
        "2",
        "--exclude-tests",
        "--json",
        "--root",
        root,
    ]);
    assert_eq!(
        scoped
            .get("scope")
            .and_then(|s| s.get("inBlastRadius"))
            .and_then(JsonVal::as_str),
        Some("src/auth.ts")
    );
    let scoped_matches = scoped.get("matches").and_then(JsonVal::as_arr).unwrap();
    let files: Vec<&str> = scoped_matches
        .iter()
        .filter_map(|m| m.get("file").and_then(JsonVal::as_str))
        .collect();
    assert!(!files.contains(&"src/unrelated.ts"));
    assert!(files.contains(&"src/api.ts"));
    assert!(files.contains(&"src/panel.vue"));

    let api_hit = scoped_matches
        .iter()
        .find(|m| m.get("file").and_then(JsonVal::as_str) == Some("src/api.ts"))
        .expect("api.ts hit");
    assert_eq!(
        api_hit.get("function").and_then(JsonVal::as_str),
        Some("authorizeRequest")
    );
    assert_eq!(api_hit.get("line").and_then(JsonVal::as_usize), Some(3));
    assert_eq!(api_hit.get("endLine").and_then(JsonVal::as_usize), Some(5));
    assert_eq!(
        api_hit
            .get("captures")
            .and_then(|c| c.get("TOK"))
            .and_then(JsonVal::as_str),
        Some("req.headers[\"authorization\"]")
    );

    // 3. Variadic `fetch($URL, $$$OPTS)` matches both 1-arg and 2-arg calls + `--paths-only`.
    let (variadic, _) = parse_cli_json(&[
        "match",
        "fetch($URL, $$$OPTS)",
        "--json",
        "--root",
        root,
    ]);
    assert_eq!(
        variadic.get("totalMatches").and_then(JsonVal::as_usize),
        Some(2)
    );
    let match_paths = run_cli(&[
        "match",
        "fetch($URL, $$$OPTS)",
        "--paths-only",
        "--root",
        root,
    ]);
    assert!(match_paths.status.success());
    assert_eq!(
        String::from_utf8(match_paths.stdout).unwrap(),
        "src/admin.ts\nsrc/api.ts\n"
    );

    // 4. Repeated metavariable `$A && $A()` matches `cb && cb()`.
    let (rep, _) = parse_cli_json(&["match", "$A && $A()", "--json", "--root", root]);
    assert_eq!(rep.get("totalMatches").and_then(JsonVal::as_usize), Some(1));
    let rep_hit = &rep.get("matches").and_then(JsonVal::as_arr).unwrap()[0];
    assert_eq!(rep_hit.get("file").and_then(JsonVal::as_str), Some("src/admin.ts"));
    assert_eq!(
        rep_hit.get("function").and_then(JsonVal::as_str),
        Some("runAdmin")
    );

    // 5. Batch JSONL supports `"cmd": "match"` with `"inBlastRadius"`.
    let batch_input = "{\"id\":\"m1\",\"cmd\":\"match\",\"pattern\":\"verifyToken($TOK)\",\"inBlastRadius\":\"src/auth.ts\",\"direction\":\"upstream\",\"excludeTests\":true}\n";
    let batch_out = run_cli_with_stdin(&["batch", "--json", "--root", root], batch_input.as_bytes());
    assert!(batch_out.status.success());
    let batch_json = parse_json(String::from_utf8_lossy(&batch_out.stdout).trim()).unwrap();
    assert_eq!(batch_json.get("ok").and_then(JsonVal::as_bool), Some(true));
    assert_eq!(batch_json.get("id").and_then(JsonVal::as_str), Some("m1"));
    assert_eq!(
        batch_json.get("command").and_then(JsonVal::as_str),
        Some("match")
    );
    assert_eq!(
        batch_json.get("totalMatches").and_then(JsonVal::as_usize),
        Some(3)
    );

    // 6. Invalid pattern and flag misuse return exit code 2.
    let bad_pat = run_cli(&["match", "$A", "--json", "--root", root]);
    assert_eq!(bad_pat.status.code(), Some(2));

    let bad_scope = run_cli(&[
        "deps",
        "src/auth.ts",
        "--in-blast-radius",
        "src/auth.ts",
        "--root",
        root,
    ]);
    assert_eq!(bad_scope.status.code(), Some(2));
}

#[test]
fn match_json_respects_8192_byte_budget_on_many_hits() {
    let ws = TempWorkspace::new("match-8kib-budget");
    let mut big = String::from("export function spam() {\n");
    for i in 0..250usize {
        big.push_str(&format!(
            "  trackEvent(\"event_name_{i:04}_with_extra_payload_padding\", payload_{i:04});\n"
        ));
    }
    big.push_str("}\n");
    ws.write("src/spam.ts", &big);
    let root = ws.path().to_str().unwrap();

    let (_, _) = parse_cli_json(&["build", "--json", "--root", root]);
    let (res, raw_len) = parse_cli_json(&[
        "match",
        "trackEvent($NAME, $DATA)",
        "--json",
        "--out",
        "reports/full-match.json",
        "--root",
        root,
    ]);
    assert!(raw_len <= MAX_OUTPUT_BYTES);
    assert_eq!(res.get("truncated").and_then(JsonVal::as_bool), Some(true));
    assert_eq!(res.get("totalMatches").and_then(JsonVal::as_usize), Some(250));
    assert!(ws.path().join("reports/full-match.json").is_file());
}

#[test]
fn c_cross_tu_call_graph_and_function_path_and_macros() {
    let ws = TempWorkspace::new("c-call-graph-p0a");
    ws.write(
        "src/sshbuf.h",
        "#ifndef SSHBUF_H\n\
         #define SSHBUF_H\n\
         int sshbuf_get_string_direct(void *buf, const char **p, size_t *len);\n\
         #define sshbuf_skip_string(buf) sshbuf_get_string_direct(buf, NULL, NULL)\n\
         #endif\n",
    );
    ws.write(
        "src/sshkey.h",
        "#ifndef SSHKEY_H\n\
         #define SSHKEY_H\n\
         int sshkey_from_blob(const unsigned char *blob, size_t blen);\n\
         #endif\n",
    );
    ws.write(
        "src/sshbuf.c",
        "#include \"sshbuf.h\"\n\
         static void private_helper(void) {}\n\
         int sshbuf_get_string_direct(void *buf, const char **p, size_t *len) {\n\
             private_helper();\n\
             return 0;\n\
         }\n",
    );
    ws.write(
        "src/sshkey.c",
        "#include \"sshkey.h\"\n\
         #include \"sshbuf.h\"\n\
         int sshkey_from_blob(const unsigned char *blob, size_t blen) {\n\
             return sshbuf_skip_string((void *)blob);\n\
         }\n",
    );
    ws.write(
        "src/sshd_session.c",
        "static void local_only(void) {}\n\
         int parse_hostkeys(const unsigned char *b, size_t n) {\n\
             local_only();\n\
             return sshkey_from_blob(b, n);\n\
         }\n\
         int main(int argc, char **argv) {\n\
             return parse_hostkeys((const unsigned char *)argv[0], (size_t)argc);\n\
         }\n",
    );

    let root = ws.path().to_str().unwrap();
    let (build, _) = parse_cli_json(&["build", "--json", "--root", root]);
    assert_eq!(build.get("nodeCount").and_then(JsonVal::as_usize), Some(5));

    // File-level call path works across TUs even without #include "sshkey.h", and flows through macro `sshbuf_skip_string`!
    let (path_res, _) = parse_cli_json(&[
        "path",
        "src/sshd_session.c",
        "src/sshbuf.c",
        "--relation",
        "calls",
        "--json",
        "--root",
        root,
    ]);
    assert_eq!(path_res.get("found").and_then(JsonVal::as_bool), Some(true));
    assert_eq!(path_res.get("hopCount").and_then(JsonVal::as_usize), Some(2));
    let nodes: Vec<&str> = path_res
        .get("path")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .iter()
        .filter_map(JsonVal::as_str)
        .collect();
    assert_eq!(
        nodes,
        vec!["src/sshd_session.c", "src/sshkey.c", "src/sshbuf.c"]
    );

    // Function-level path (`main` -> `sshbuf_get_string_direct`) traverses cross-TU + macro expansion directly!
    let (fn_path, _) = parse_cli_json(&[
        "path",
        "main",
        "sshbuf_get_string_direct",
        "--json",
        "--root",
        root,
    ]);
    assert_eq!(fn_path.get("mode").and_then(JsonVal::as_str), Some("function"));
    assert_eq!(fn_path.get("found").and_then(JsonVal::as_bool), Some(true));
    assert_eq!(fn_path.get("hopCount").and_then(JsonVal::as_usize), Some(3));
    let fn_chain: Vec<&str> = fn_path
        .get("path")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .iter()
        .filter_map(JsonVal::as_str)
        .collect();
    assert_eq!(
        fn_chain,
        vec![
            "src/sshd_session.c:main",
            "src/sshd_session.c:parse_hostkeys",
            "src/sshkey.c:sshkey_from_blob",
            "src/sshbuf.c:sshbuf_get_string_direct",
        ]
    );
}

#[test]
fn c_security_sinks_taxonomy_vla_format_string_and_taint_lite() {
    let ws = TempWorkspace::new("c-sinks-taint-p0b-p3");
    ws.write(
        "src/net_handler.c",
        "#include <string.h>\n\
         #include <stdlib.h>\n\
         #include <stdio.h>\n\
         struct session_state { int active; };\n\
         struct session_state g_sess;\n\
         void copy_payload(char *dst, const char *src, size_t n) {\n\
             char stack_vla[n];\n\
             char *heap = malloc(n);\n\
             memcpy(dst, src, n);\n\
             g_sess.active = 1;\n\
             printf(\"safe literal %zu\\n\", n);\n\
             printf(src);\n\
             free(heap);\n\
             (void)stack_vla;\n\
         }\n\
         void handle_client(int sock_fd) {\n\
             char buf[256];\n\
             char out[256];\n\
             ssize_t r = recv(sock_fd, buf, sizeof(buf), 0);\n\
             if (r > 0) {\n\
                 copy_payload(out, buf, (size_t)r);\n\
             }\n\
             system(buf);\n\
         }\n",
    );

    let root = ws.path().to_str().unwrap();
    let (_, _) = parse_cli_json(&["build", "--json", "--root", root]);

    let (memcopy, _) = parse_cli_json(&[
        "stores",
        "--sink",
        "memory-copy",
        "--direct-only",
        "--json",
        "--root",
        root,
    ]);
    let mc_sinks = memcopy.get("sinks").and_then(JsonVal::as_arr).unwrap();
    assert!(mc_sinks.iter().any(|s| {
        s.get("api").and_then(JsonVal::as_str) == Some("memcpy")
            && s.get("lengthFromParam").and_then(JsonVal::as_bool) == Some(true)
    }));

    let (allocs, _) = parse_cli_json(&[
        "stores",
        "--sink",
        "allocation",
        "--direct-only",
        "--json",
        "--root",
        root,
    ]);
    let alloc_sinks = allocs.get("sinks").and_then(JsonVal::as_arr).unwrap();
    assert!(alloc_sinks.iter().any(|s| {
        s.get("api").and_then(JsonVal::as_str) == Some("malloc")
            && s.get("lengthFromParam").and_then(JsonVal::as_bool) == Some(true)
    }));
    assert!(alloc_sinks.iter().any(|s| {
        s.get("api").and_then(JsonVal::as_str) == Some("vla")
            && s.get("lengthFromParam").and_then(JsonVal::as_bool) == Some(true)
    }));

    let (fmts, _) = parse_cli_json(&[
        "stores",
        "--sink",
        "format-string",
        "--direct-only",
        "--json",
        "--root",
        root,
    ]);
    let fmt_sinks = fmts.get("sinks").and_then(JsonVal::as_arr).unwrap();
    assert_eq!(fmt_sinks.len(), 1);
    assert_eq!(fmt_sinks[0].get("api").and_then(JsonVal::as_str), Some("printf"));

    let (netr, _) = parse_cli_json(&["stores", "--sink", "network-read", "--direct-only", "--json", "--root", root]);
    assert_eq!(netr.get("sinkCount").and_then(JsonVal::as_usize), Some(1));
    let (pexec, _) = parse_cli_json(&["stores", "--sink", "process-exec", "--direct-only", "--json", "--root", root]);
    assert_eq!(pexec.get("sinkCount").and_then(JsonVal::as_usize), Some(1));
    let (mstore, _) = parse_cli_json(&["stores", "--sink", "memory-store", "--direct-only", "--json", "--root", root]);
    assert!(mstore.get("sinkCount").and_then(JsonVal::as_usize).unwrap_or(0) >= 1);

    let (taint, raw_len) = parse_cli_json(&["taint", "--json", "--root", root]);
    assert!(raw_len <= MAX_OUTPUT_BYTES);
    let leads = taint.get("leads").and_then(JsonVal::as_arr).unwrap();
    assert!(leads.iter().any(|l| {
        l.get("sinkApi").and_then(JsonVal::as_str) == Some("memcpy")
            && l.get("sourceKind").and_then(JsonVal::as_str) == Some("network-read")
            && l.get("lengthFromParam").and_then(JsonVal::as_bool) == Some(true)
    }));
    assert!(leads.iter().any(|l| {
        l.get("sinkApi").and_then(JsonVal::as_str) == Some("malloc")
            && l.get("sourceKind").and_then(JsonVal::as_str) == Some("network-read")
    }));
    assert!(leads.iter().any(|l| {
        l.get("sinkApi").and_then(JsonVal::as_str) == Some("system")
            && l.get("sourceTainted").and_then(JsonVal::as_bool) == Some(true)
    }));
}

#[test]
fn c_fn_pointer_dispatch_tables_vtables_and_setter_edges() {
    let ws = TempWorkspace::new("c-fn-ptr-p1a");
    ws.write(
        "src/packet.h",
        "typedef struct PacketType { unsigned char type; void (*handler)(void); } packettype;\n",
    );
    ws.write("src/auth_handler.c", "void recv_msg_userauth(void) {}\n");
    ws.write(
        "src/session_tbl.c",
        "#include \"packet.h\"\n\
         static const packettype svr_packettypes[] = {\n\
             { 50, recv_msg_userauth },\n\
             { 0, NULL }\n\
         };\n",
    );
    ws.write(
        "src/process_pkt.c",
        "#include \"packet.h\"\n\
         void process_packet(packettype *tbl, int i) {\n\
             tbl[i].handler();\n\
         }\n",
    );

    ws.write(
        "src/dispatch.c",
        "struct ssh { void (*dispatch[64])(int); };\n\
         void ssh_dispatch_set(struct ssh *s, int t, void (*fn)(int)) {\n\
             s->dispatch[t] = fn;\n\
         }\n\
         void ssh_dispatch_run(struct ssh *s, int t) {\n\
             (*s->dispatch[t])(t);\n\
         }\n",
    );
    ws.write(
        "src/kex_handler.c",
        "void input_kexinit(int t) { (void)t; }\n\
         void setup_kex(struct ssh *s) {\n\
             ssh_dispatch_set(s, 20, &input_kexinit);\n\
         }\n",
    );

    ws.write(
        "src/cfilter.h",
        "struct Curl_cftype { const char *name; int (*do_recv)(void *cf); };\n",
    );
    ws.write(
        "src/cf_sock.c",
        "#include \"cfilter.h\"\n\
         static int cf_socket_recv(void *cf) { (void)cf; return 0; }\n\
         struct Curl_cftype Curl_cft_tcp = { \"TCP\", cf_socket_recv };\n",
    );
    ws.write(
        "src/cfilters.c",
        "#include \"cfilter.h\"\n\
         int run_recv(struct Curl_cftype *cft, void *cf) {\n\
             return cft->do_recv(cf);\n\
         }\n",
    );

    let root = ws.path().to_str().unwrap();
    let (_, _) = parse_cli_json(&["build", "--json", "--root", root]);

    let (p1, _) = parse_cli_json(&[
        "path",
        "src/process_pkt.c",
        "src/auth_handler.c",
        "--relation",
        "indirect-calls",
        "--json",
        "--root",
        root,
    ]);
    assert_eq!(p1.get("found").and_then(JsonVal::as_bool), Some(true));

    let (p2, _) = parse_cli_json(&[
        "path",
        "src/dispatch.c",
        "src/kex_handler.c",
        "--relation",
        "indirect-calls",
        "--json",
        "--root",
        root,
    ]);
    assert_eq!(p2.get("found").and_then(JsonVal::as_bool), Some(true));

    let (p3, _) = parse_cli_json(&[
        "path",
        "src/cfilters.c",
        "src/cf_sock.c",
        "--relation",
        "indirect-calls",
        "--json",
        "--root",
        root,
    ]);
    assert_eq!(p3.get("found").and_then(JsonVal::as_bool), Some(true));

    let (fp, _) = parse_cli_json(&["path", "run_recv", "cf_socket_recv", "--json", "--root", root]);
    assert_eq!(fp.get("found").and_then(JsonVal::as_bool), Some(true));
    assert_eq!(fp.get("hopCount").and_then(JsonVal::as_usize), Some(1));
}

#[test]
fn c_ifdef_guards_and_compile_commands_pruning() {
    let ws = TempWorkspace::new("c-ifdef-compdb-p1b");
    ws.write(
        "include/custom.h",
        "#ifndef CUSTOM_H\n#define CUSTOM_H\nint active_api(void);\n#endif\n",
    );
    ws.write(
        "src/app.c",
        "#include \"custom.h\"\n\
         int main(void) {\n\
         #ifdef USE_FAST_PATH\n\
             return active_api();\n\
         #else\n\
             return disabled_shim();\n\
         #endif\n\
         }\n",
    );
    ws.write("src/active.c", "int active_api(void) { return 42; }\n");
    ws.write(
        "openbsd-compat/shim.c",
        "#ifndef HAVE_SHIM\n\
         int disabled_shim(void) { return 0; }\n\
         #endif\n",
    );

    let root = ws.path().to_str().unwrap();

    let (_, _) = parse_cli_json(&["build", "--json", "--root", root]);
    let graph_json =
        parse_json(&fs::read_to_string(ws.path().join(".crew/graph.json")).unwrap()).unwrap();
    let shim_node = graph_json
        .get("nodes")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .iter()
        .find(|n| n.get("file").and_then(JsonVal::as_str) == Some("openbsd-compat/shim.c"))
        .expect("shim node");
    assert_eq!(
        shim_node.get("guard").and_then(JsonVal::as_str),
        Some("!HAVE_SHIM")
    );

    let root_json = root.replace('\\', "/");
    let compdb = format!(
        r#"[
  {{"directory": "{root_json}", "file": "src/app.c", "arguments": ["cc", "-DUSE_FAST_PATH", "-Iinclude", "-c", "src/app.c"]}},
  {{"directory": "{root_json}", "file": "src/active.c", "arguments": ["cc", "-Iinclude", "-c", "src/active.c"]}}
]"#
    );
    ws.write("compile_commands.json", &compdb);

    let (_, _) = parse_cli_json(&["build", "--force", "--json", "--root", root]);
    let (to_active, _) =
        parse_cli_json(&["path", "src/app.c", "src/active.c", "--json", "--root", root]);
    assert_eq!(to_active.get("found").and_then(JsonVal::as_bool), Some(true));
    let (to_shim, _) = parse_cli_json(&[
        "path",
        "src/app.c",
        "openbsd-compat/shim.c",
        "--json",
        "--root",
        root,
    ]);
    assert_eq!(to_shim.get("found").and_then(JsonVal::as_bool), Some(false));

    let g2 = parse_json(&fs::read_to_string(ws.path().join(".crew/graph.json")).unwrap()).unwrap();
    let nodes2 = g2.get("nodes").and_then(JsonVal::as_arr).unwrap();
    let app_n = nodes2
        .iter()
        .find(|n| n.get("file").and_then(JsonVal::as_str) == Some("src/app.c"))
        .unwrap();
    let shim_n = nodes2
        .iter()
        .find(|n| n.get("file").and_then(JsonVal::as_str) == Some("openbsd-compat/shim.c"))
        .unwrap();
    assert_eq!(app_n.get("compiled").and_then(JsonVal::as_bool), Some(true));
    assert_eq!(shim_n.get("compiled").and_then(JsonVal::as_bool), Some(false));
}

#[test]
fn c_usability_blast_radius_member_list_and_c_entrypoint_seeding() {
    let ws = TempWorkspace::new("c-usability-p2");
    ws.write("include/mylib.h", "int mylib_public_fn(int x);\n");
    ws.write("lib/api.c", "int mylib_public_fn(int x) { return x + 1; }\n");
    ws.write(
        "src/svr.c",
        "#if MULTI\nint dropbear_main(int argc, char **argv)\n#else\nint main(int argc, char **argv)\n#endif\n{\n    return mylib_public_fn(argc);\n}\n",
    );
    ws.write(
        "fuzz/target.c",
        "int LLVMFuzzerTestOneInput(const unsigned char *data, size_t size) {\n    return (int)size;\n}\n",
    );
    ws.write("src/unused.c", "void dead_fn(void) {}\n");

    let root = ws.path().to_str().unwrap();
    let (_, _) = parse_cli_json(&["build", "--json", "--root", root]);

    let br_human = run_cli(&["blast-radius", "lib/api.c", "--list", "--root", root]);
    assert!(br_human.status.success());
    let br_out = String::from_utf8_lossy(&br_human.stdout);
    assert!(br_out.contains("blast-radius (lib/api.c):"), "got: {br_out}");
    assert!(
        br_out.contains("src/svr.c"),
        "expected member file src/svr.c in: {br_out}"
    );

    let (ep_json, _) = parse_cli_json(&["orphans", "--entrypoints", "--json", "--root", root]);
    assert_eq!(
        ep_json.get("entrypointsOnly").and_then(JsonVal::as_bool),
        Some(true)
    );
    assert_eq!(ep_json.get("orphanCount").and_then(JsonVal::as_usize), Some(0));
    let ep_files: Vec<&str> = ep_json
        .get("entrypoints")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .iter()
        .filter_map(|e| e.get("file").and_then(JsonVal::as_str))
        .collect();
    assert!(
        ep_files.contains(&"src/svr.c"),
        "expected src/svr.c in {ep_files:?}"
    );
    assert!(
        ep_files.contains(&"fuzz/target.c"),
        "expected fuzz/target.c in {ep_files:?}"
    );
    assert!(!ep_files.contains(&"src/unused.c"));
}

#[test]
fn rust_security_audit_calls_macros_trait_dispatch_sinks_cfg_entrypoints_and_taint() {
    let ws = TempWorkspace::new("rust-security-audit-parity");

    ws.write(
        "Cargo.toml",
        concat!(
            "[workspace]\n",
            "members = [\"crates/app\", \"crates/crypto\"]\n",
        ),
    );
    ws.write(
        "crates/app/Cargo.toml",
        concat!(
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\n",
            "[[bin]]\nname = \"daemon\"\npath = \"src/daemon_entry.rs\"\n",
        ),
    );
    ws.write(
        "crates/crypto/Cargo.toml",
        "[package]\nname = \"crypto\"\nversion = \"0.1.0\"\n",
    );

    ws.write(
        "crates/crypto/src/lib.rs",
        "pub mod cipher;\npub use cipher::decrypt_frame;\n",
    );
    ws.write(
        "crates/crypto/src/cipher.rs",
        concat!(
            "pub fn decrypt_frame(ptr: *const u8, len: usize) -> Vec<u8> {\n",
            "    let mut out = Vec::with_capacity(len);\n",
            "    unsafe {\n",
            "        let slice = std::slice::from_raw_parts(ptr, len);\n",
            "        std::ptr::copy_nonoverlapping(slice.as_ptr(), out.as_mut_ptr(), len);\n",
            "        out.set_len(len);\n",
            "    }\n",
            "    out\n",
            "}\n",
            "\n",
            "#[cfg(feature = \"experimental\")]\n",
            "pub fn experimental_alloc(n: usize) -> Vec<u8> {\n",
            "    Vec::with_capacity(n)\n",
            "}\n",
            "\n",
            "#[cfg(test)]\n",
            "mod tests {\n",
            "    use super::*;\n",
            "    pub fn test_only_unsafe(n: usize) {\n",
            "        let _ = Vec::with_capacity(n);\n",
            "    }\n",
            "}\n",
        ),
    );

    ws.write(
        "crates/app/src/unix_only.rs",
        concat!(
            "#![cfg(unix)]\n",
            "pub fn unix_helper() -> usize { 1 }\n",
        ),
    );

    ws.write(
        "crates/app/src/handler.rs",
        concat!(
            "pub trait FrameHandler {\n",
            "    fn process_frame(&self, ptr: *const u8, len: usize);\n",
            "}\n",
            "pub struct SshHandler;\n",
            "impl FrameHandler for SshHandler {\n",
            "    fn process_frame(&self, ptr: *const u8, len: usize) {\n",
            "        let _ = crypto::decrypt_frame(ptr, len);\n",
            "    }\n",
            "}\n",
        ),
    );

    ws.write(
        "crates/app/src/macros.rs",
        concat!(
            "macro_rules! dispatch_crypto {\n",
            "    ($p:expr, $n:expr) => { decrypt_frame($p, $n) };\n",
            "}\n",
        ),
    );

    ws.write(
        "crates/app/src/daemon_entry.rs",
        concat!(
            "use std::net::TcpStream;\n",
            "use std::io::Read;\n",
            "mod unix_only;\n",
            "mod handler;\n",
            "mod macros;\n",
            "\n",
            "pub fn read_and_dispatch(stream: &mut TcpStream, h: &dyn handler::FrameHandler) {\n",
            "    let mut buf = [0u8; 64];\n",
            "    let n = stream.read(&mut buf).unwrap_or(0);\n",
            "    h.process_frame(buf.as_ptr(), n);\n",
            "    let _ = dispatch_crypto!(buf.as_ptr(), n);\n",
            "}\n",
        ),
    );

    ws.write(
        "crates/app/src/ffi.rs",
        concat!(
            "#[no_mangle]\n",
            "pub extern \"C\" fn ffi_ingest(ptr: *const u8, len: usize) {\n",
            "    let _ = crypto::decrypt_frame(ptr, len);\n",
            "}\n",
        ),
    );

    ws.write(
        "crates/app/src/fuzz_entry.rs",
        concat!(
            "fuzz_target!(|data: &[u8]| {\n",
            "    let _ = data.len();\n",
            "});\n",
        ),
    );

    let root = ws.path().to_str().unwrap();
    let (_, _) = parse_cli_json(&["build", "--json", "--root", root]);

    // 1. Cross-crate call edge & trait dynamic dispatch (`--relation indirect-calls`)
    let (to_cipher, _) = parse_cli_json(&[
        "path",
        "crates/app/src/daemon_entry.rs",
        "crates/crypto/src/cipher.rs",
        "--relation",
        "calls",
        "--json",
        "--root",
        root,
    ]);
    assert_eq!(
        to_cipher.get("found").and_then(JsonVal::as_bool),
        Some(true),
        "expected call path daemon_entry.rs -> cipher.rs: {to_cipher:?}"
    );

    let (indirect_deps, _) = parse_cli_json(&[
        "deps",
        "crates/app/src/daemon_entry.rs",
        "--relation",
        "calls",
        "--json",
        "--root",
        root,
    ]);
    let dep_files: Vec<&str> = indirect_deps
        .get("dependencies")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .iter()
        .filter_map(|d| d.get("file").and_then(JsonVal::as_str))
        .collect();
    assert!(
        dep_files.contains(&"crates/app/src/handler.rs"),
        "expected handler.rs via trait/call edge in {dep_files:?}"
    );
    assert!(
        dep_files.contains(&"crates/crypto/src/cipher.rs"),
        "expected cipher.rs via macro_rules! call edge in {dep_files:?}"
    );

    // 2. Rust security sinks: unsafe-op, allocation, memory-copy, network-read
    let (unsafe_stores, _) = parse_cli_json(&[
        "stores",
        "--sink",
        "unsafe-op",
        "--direct-only",
        "--json",
        "--root",
        root,
    ]);
    let unsafe_apis: Vec<&str> = unsafe_stores
        .get("sinks")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .iter()
        .filter_map(|s| s.get("api").and_then(JsonVal::as_str))
        .collect();
    assert!(
        unsafe_apis.iter().any(|a| a.contains("from_raw_parts")),
        "expected from_raw_parts unsafe-op sink in {unsafe_apis:?}"
    );
    assert!(
        unsafe_apis.iter().any(|a| a.contains("set_len")),
        "expected set_len unsafe-op sink in {unsafe_apis:?}"
    );

    let (alloc_stores, _) = parse_cli_json(&[
        "stores",
        "--sink",
        "allocation",
        "--direct-only",
        "--json",
        "--root",
        root,
    ]);
    let alloc_sinks = alloc_stores.get("sinks").and_then(JsonVal::as_arr).unwrap();
    assert!(
        alloc_sinks.iter().any(|s| {
            s.get("api").and_then(JsonVal::as_str) == Some("Vec::with_capacity")
                && s.get("lengthFromParam").and_then(JsonVal::as_bool) == Some(true)
        }),
        "expected Vec::with_capacity with lengthFromParam=true in {alloc_sinks:?}"
    );
    // Verify #[cfg(feature = "experimental")] guard was tagged on experimental_alloc's sink
    assert!(
        alloc_sinks.iter().any(|s| {
            s.get("function").and_then(JsonVal::as_str) == Some("experimental_alloc")
                && s.get("guard")
                    .and_then(JsonVal::as_str)
                    .is_some_and(|g| g.contains("experimental"))
        }),
        "expected cfg(feature = \"experimental\") guard in {alloc_sinks:?}"
    );

    // Verify file-level `#![cfg(unix)]` guard on unix_only.rs node
    let graph_json =
        parse_json(&fs::read_to_string(ws.path().join(".crew/graph.json")).unwrap()).unwrap();
    let unix_node = graph_json
        .get("nodes")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .iter()
        .find(|n| n.get("file").and_then(JsonVal::as_str) == Some("crates/app/src/unix_only.rs"))
        .expect("unix_only node");
    assert_eq!(
        unix_node.get("guard").and_then(JsonVal::as_str),
        Some("cfg(unix)")
    );

    // 3. Rust semantic entrypoints (`Cargo.toml` [[bin]], `#[no_mangle]`, `fuzz_target!`)
    let (ep_json, _) = parse_cli_json(&["orphans", "--entrypoints", "--json", "--root", root]);
    let ep_files: Vec<&str> = ep_json
        .get("entrypoints")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .iter()
        .filter_map(|e| e.get("file").and_then(JsonVal::as_str))
        .collect();
    assert!(
        ep_files.contains(&"crates/app/src/ffi.rs"),
        "expected ffi.rs entrypoint in {ep_files:?}"
    );
    assert!(
        ep_files.contains(&"crates/app/src/fuzz_entry.rs"),
        "expected fuzz_entry.rs entrypoint in {ep_files:?}"
    );
    assert!(
        ep_files.contains(&"crates/app/src/daemon_entry.rs"),
        "expected daemon_entry.rs entrypoint in {ep_files:?}"
    );

    // 4. Rust taint leads from `read_and_dispatch` / `ffi_ingest` -> `decrypt_frame`, excluding `cfg(test)`
    let (taint_json, _) = parse_cli_json(&["taint", "--json", "--root", root]);
    let leads = taint_json.get("leads").and_then(JsonVal::as_arr).unwrap();
    assert!(
        leads.iter().any(|l| {
            l.get("sinkFile").and_then(JsonVal::as_str) == Some("crates/crypto/src/cipher.rs")
                && l.get("sinkKind").and_then(JsonVal::as_str) == Some("allocation")
        }),
        "expected Rust taint lead into cipher.rs allocation: {leads:?}"
    );
    assert!(
        !leads
            .iter()
            .any(|l| l.get("sinkFunction").and_then(JsonVal::as_str) == Some("test_only_unsafe")),
        "cfg(test) functions must be excluded from taint leads: {leads:?}"
    );
}

#[test]
fn js_ts_security_audit_sinks_dispatch_tables_routes_env_guards_entrypoints_and_taint() {
    let ws = TempWorkspace::new("js-ts-security-audit-parity");

    ws.write(
        "package.json",
        concat!(
            "{\n",
            "  \"name\": \"demo-web\",\n",
            "  \"main\": \"dist/boot.js\",\n",
            "  \"bin\": { \"demo-cli\": \"bin/cli.js\" }\n",
            "}\n",
        ),
    );
    ws.write(
        "src/types.ts",
        "export interface JobPayload { cmd: string; html: string; size: number; }\n",
    );
    ws.write(
        "src/lib/exec.ts",
        concat!(
            "import { exec } from 'node:child_process';\n",
            "export function runShell(cmd: string) {\n",
            "    return exec(cmd);\n",
            "}\n",
        ),
    );
    ws.write(
        "src/lib/index.ts",
        "export { runShell } from './exec';\n",
    );
    ws.write(
        "src/render.ts",
        concat!(
            "export function renderWidget(el: any, html: string) {\n",
            "    el.innerHTML = html;\n",
            "}\n",
        ),
    );
    ws.write(
        "src/handlers.ts",
        concat!(
            "import type { JobPayload } from './types';\n",
            "import { runShell } from './lib';\n",
            "import { renderWidget } from './render';\n",
            "\n",
            "const actions = { render: renderWidget };\n",
            "\n",
            "export function handleJob(req: any, res: any) {\n",
            "    const { cmd, html, size } = req.body;\n",
            "    const buf = Buffer.allocUnsafe(size);\n",
            "    runShell(cmd);\n",
            "    actions[req.query.op](res, html);\n",
            "    if (process.env.NODE_ENV !== 'production') {\n",
            "        eval(cmd);\n",
            "    }\n",
            "    return buf;\n",
            "}\n",
        ),
    );
    ws.write(
        "src/boot.ts",
        concat!(
            "import { handleJob } from './handlers';\n",
            "const app: any = {};\n",
            "app.post('/job', handleJob);\n",
            "app.listen(3000);\n",
        ),
    );
    ws.write(
        "bin/cli.js",
        "#!/usr/bin/env node\nconsole.log('hi');\n",
    );
    ws.write(
        "app/api/eval/route.ts",
        concat!(
            "export async function POST(request: any) {\n",
            "    const data = await request.json();\n",
            "    const fn = new Function(data);\n",
            "    return fn();\n",
            "}\n",
        ),
    );

    let root = ws.path().to_str().unwrap();
    let (_, _) = parse_cli_json(&["build", "--json", "--root", root]);

    // 1. `--relation calls` includes confirmed calls (including 2-hop barrel `src/lib/exec.ts`)
    //    and excludes type-only import `src/types.ts`!
    let (call_deps, _) = parse_cli_json(&[
        "deps",
        "src/handlers.ts",
        "--relation",
        "calls",
        "--json",
        "--root",
        root,
    ]);
    let call_dep_files: Vec<&str> = call_deps
        .get("dependencies")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .iter()
        .filter_map(|d| d.get("file").and_then(JsonVal::as_str))
        .collect();
    assert!(
        call_dep_files.contains(&"src/lib/exec.ts"),
        "expected barrel-resolved call edge to src/lib/exec.ts in {call_dep_files:?}"
    );
    assert!(
        call_dep_files.contains(&"src/render.ts"),
        "expected dispatch-table call edge to src/render.ts in {call_dep_files:?}"
    );
    assert!(
        !call_dep_files.contains(&"src/types.ts"),
        "type-only import src/types.ts must not appear under --relation calls: {call_dep_files:?}"
    );

    // 2. JS/TS security sinks: code-eval (with NODE_ENV guard), dom-xss, allocation, network-read
    let (eval_stores, _) = parse_cli_json(&[
        "stores",
        "--sink",
        "code-eval",
        "--direct-only",
        "--json",
        "--root",
        root,
    ]);
    let eval_sinks = eval_stores.get("sinks").and_then(JsonVal::as_arr).unwrap();
    assert!(
        eval_sinks.iter().any(|s| {
            s.get("api").and_then(JsonVal::as_str) == Some("eval")
                && s.get("sourceTainted").and_then(JsonVal::as_bool) == Some(true)
                && s.get("guard")
                    .and_then(JsonVal::as_str)
                    .is_some_and(|g| g.contains("NODE_ENV"))
        }),
        "expected guarded source-tainted eval sink in {eval_sinks:?}"
    );
    assert!(
        eval_sinks
            .iter()
            .any(|s| s.get("api").and_then(JsonVal::as_str) == Some("new Function")),
        "expected new Function code-eval sink in {eval_sinks:?}"
    );

    let (xss_stores, _) = parse_cli_json(&[
        "stores",
        "--sink",
        "dom-xss",
        "--direct-only",
        "--json",
        "--root",
        root,
    ]);
    let xss_sinks = xss_stores.get("sinks").and_then(JsonVal::as_arr).unwrap();
    assert!(
        xss_sinks.iter().any(|s| {
            s.get("api").and_then(JsonVal::as_str) == Some(".innerHTML=")
                && s.get("lengthFromParam").and_then(JsonVal::as_bool) == Some(true)
        }),
        "expected .innerHTML= dom-xss sink with param taint in {xss_sinks:?}"
    );

    let (alloc_stores, _) = parse_cli_json(&[
        "stores",
        "--sink",
        "allocation",
        "--direct-only",
        "--json",
        "--root",
        root,
    ]);
    let alloc_sinks = alloc_stores.get("sinks").and_then(JsonVal::as_arr).unwrap();
    assert!(
        alloc_sinks.iter().any(|s| {
            s.get("api").and_then(JsonVal::as_str) == Some("Buffer.allocUnsafe")
                && s.get("sourceTainted").and_then(JsonVal::as_bool) == Some(true)
        }),
        "expected Buffer.allocUnsafe source-tainted allocation sink in {alloc_sinks:?}"
    );

    // 3. JS/TS semantic entrypoints (`package.json`, `http-server`, Next.js `route-export`, CLI shebang)
    let (ep_json, _) = parse_cli_json(&["orphans", "--entrypoints", "--json", "--root", root]);
    let ep_files: Vec<&str> = ep_json
        .get("entrypoints")
        .and_then(JsonVal::as_arr)
        .unwrap()
        .iter()
        .filter_map(|e| e.get("file").and_then(JsonVal::as_str))
        .collect();
    assert!(
        ep_files.contains(&"src/boot.ts"),
        "expected src/boot.ts entrypoint in {ep_files:?}"
    );
    assert!(
        ep_files.contains(&"bin/cli.js"),
        "expected bin/cli.js entrypoint in {ep_files:?}"
    );
    assert!(
        ep_files.contains(&"app/api/eval/route.ts"),
        "expected app/api/eval/route.ts entrypoint in {ep_files:?}"
    );

    // 4. JS/TS taint leads: req.body -> eval, exec (cross-file via barrel), innerHTML (via dispatch table), Buffer.allocUnsafe, new Function
    let (taint_json, _) = parse_cli_json(&["taint", "--json", "--root", root]);
    let leads = taint_json.get("leads").and_then(JsonVal::as_arr).unwrap();
    assert!(
        leads
            .iter()
            .any(|l| l.get("sinkKind").and_then(JsonVal::as_str) == Some("code-eval")),
        "expected code-eval taint lead in {leads:?}"
    );
    assert!(
        leads
            .iter()
            .any(|l| l.get("sinkKind").and_then(JsonVal::as_str) == Some("process-exec")
                && l.get("sinkFile").and_then(JsonVal::as_str) == Some("src/lib/exec.ts")),
        "expected cross-file process-exec taint lead into src/lib/exec.ts in {leads:?}"
    );
    assert!(
        leads
            .iter()
            .any(|l| l.get("sinkKind").and_then(JsonVal::as_str) == Some("dom-xss")
                && l.get("sinkFile").and_then(JsonVal::as_str) == Some("src/render.ts")),
        "expected indirect dispatch-table dom-xss taint lead into src/render.ts in {leads:?}"
    );
}

#[test]
fn taint_filters_const_sizeof_memset_outbound_handlers_and_attributes_primitive_callers() {
    let ws = TempWorkspace::new("taint-polish-v052");

    ws.write(
        "src/sshbuf.c",
        concat!(
            "#include <string.h>\n",
            "void sshbuf_put(char *dst, const char *src, size_t len) {\n",
            "    memcpy(dst, src, len);\n",
            "}\n",
        ),
    );
    ws.write(
        "src/log.c",
        concat!(
            "#include <stdio.h>\n",
            "void sshlog(const char *msg) {\n",
            "    char out[64];\n",
            "    snprintf(out, sizeof(out), \"%s\", msg);\n",
            "}\n",
        ),
    );
    ws.write(
        "src/parser.c",
        concat!(
            "#include <string.h>\n",
            "void sshbuf_put(char *dst, const char *src, size_t len);\n",
            "void sshlog(const char *msg);\n",
            "void parse_kex_packet(char *out, const char *pkt, size_t pkt_len) {\n",
            "    char scratch[64];\n",
            "    memset(scratch, 0, sizeof scratch);\n",
            "    memset(out, 0, sizeof(*out));\n",
            "    sshbuf_put(out, pkt, pkt_len);\n",
            "}\n",
            "void ws_send_frame(char *dst, const char *src, size_t n) {\n",
            "    memcpy(dst, src, n);\n",
            "}\n",
            "typedef struct { void (*on_pkt)(char *, const char *, size_t); } Ops;\n",
            "static const Ops OPS = { ws_send_frame };\n",
            "void handle_net_read(int sock_fd) {\n",
            "    char buf[256];\n",
            "    char dst[256];\n",
            "    memset(buf, 0, sizeof(buf));\n",
            "    ssize_t n = recv(sock_fd, buf, sizeof(buf), 0);\n",
            "    if (n <= 0) { sshlog(\"eof\"); return; }\n",
            "    parse_kex_packet(dst, buf, (size_t)n);\n",
            "}\n",
        ),
    );

    let root = ws.path().to_str().unwrap();
    let (_, _) = parse_cli_json(&["build", "--json", "--root", root]);

    let (taint, _) = parse_cli_json(&["taint", "--sink", "memory-copy", "--json", "--root", root]);
    let leads = taint.get("leads").and_then(JsonVal::as_arr).unwrap();

    // 1. No constant-size `memset(..., 0, sizeof ...)` noise
    assert!(
        !leads
            .iter()
            .any(|l| l.get("sinkApi").and_then(JsonVal::as_str) == Some("memset")),
        "const-size memset must not appear in taint leads: {leads:?}"
    );
    // 2. No logging (`sshlog`) or outbound (`ws_send_frame`) false positives
    assert!(
        !leads
            .iter()
            .any(|l| l.get("sinkFunction").and_then(JsonVal::as_str) == Some("sshlog")),
        "defensive logging must not appear in taint leads: {leads:?}"
    );
    assert!(
        !leads
            .iter()
            .any(|l| l.get("sourceFunction").and_then(JsonVal::as_str) == Some("ws_send_frame")),
        "outbound ws_send_frame must not be seeded in taint leads: {leads:?}"
    );
    // 3. Real lead reaches `sshbuf_put` AND attributes it to calling parser `parse_kex_packet`!
    let sshbuf_lead = leads
        .iter()
        .find(|l| l.get("sinkFunction").and_then(JsonVal::as_str) == Some("sshbuf_put"))
        .unwrap_or_else(|| panic!("expected sshbuf_put lead in {leads:?}"));
    assert_eq!(
        sshbuf_lead.get("primitiveSink").and_then(JsonVal::as_bool),
        Some(true)
    );
    let caller = sshbuf_lead
        .get("attributedCaller")
        .and_then(JsonVal::as_obj)
        .expect("attributedCaller");
    assert_eq!(
        caller.get("function").and_then(JsonVal::as_str),
        Some("parse_kex_packet")
    );
    assert_eq!(
        caller.get("file").and_then(JsonVal::as_str),
        Some("src/parser.c")
    );

    // 4. Text output renders the `[primitive -> caller ...]` annotation
    let text_out = run_cli(&["taint", "--sink", "memory-copy", "--root", root]);
    assert!(text_out.status.success());
    let stdout = String::from_utf8_lossy(&text_out.stdout);
    assert!(
        stdout.contains("[primitive -> caller src/parser.c:") && stdout.contains("parse_kex_packet"),
        "expected primitive caller annotation in text output:\n{stdout}"
    );
}



