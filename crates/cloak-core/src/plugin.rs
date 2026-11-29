//! Custom transformers as WebAssembly plugins.
//!
//! A plugin is a WebAssembly module with **no imports**: it cannot read
//! files, the network, the clock or randomness, so its output depends only
//! on its input. It exports
//!
//! * `memory`;
//! * `cloak_alloc(len: i32) -> i32`, returning a buffer of `len` bytes;
//! * `cloak_transform(ptr: i32, len: i32) -> i64`: the input buffer holds a
//!   32-byte key followed by the value (UTF-8); the result packs the output
//!   pointer in the high 32 bits and its length in the low 32 bits;
//! * optionally `cloak_reset()`, called before every value so a bump
//!   allocator can start over.
//!
//! The key is derived per run and per domain, like the other keyed rules,
//! so equal values in one domain map to equal outputs (foreign keys hold)
//! and nothing links across runs. Each call is limited in fuel and memory;
//! a plugin that traps, runs out of fuel, returns invalid UTF-8 or more than
//! 1 MiB fails the row.
//!
//! Modules are registered by content: a policy names the plugin and pins
//! the SHA-256 of the module it was written for, and a different module
//! under the same name is refused.

use cloak_crypto::{Purpose, RootKey};
use std::collections::HashMap;
use std::sync::{Arc, OnceLock, RwLock};
use wasmi::{
    Config, Engine, Instance, Linker, Memory, Module, Store, StoreLimits, StoreLimitsBuilder,
    TypedFunc,
};

const FUEL_PER_VALUE: u64 = 5_000_000;
const MEMORY_LIMIT: usize = 32 * 1024 * 1024;
const MAX_OUTPUT: usize = 1024 * 1024;

struct Registered {
    sha256: String,
    module: Module,
}

fn engine() -> &'static Engine {
    static ENGINE: OnceLock<Engine> = OnceLock::new();
    ENGINE.get_or_init(|| {
        let mut config = Config::default();
        config.consume_fuel(true);
        Engine::new(&config)
    })
}

fn registry() -> &'static RwLock<HashMap<String, Arc<Registered>>> {
    static REGISTRY: OnceLock<RwLock<HashMap<String, Arc<Registered>>>> = OnceLock::new();
    REGISTRY.get_or_init(Default::default)
}

/// Lowercase hex SHA-256 of `bytes`.
pub fn sha256(bytes: &[u8]) -> String {
    cloak_crypto::audit::sha256_hex(bytes)
}

/// Checks a module against the plugin contract without registering it.
pub fn check(bytes: &[u8]) -> Result<(), String> {
    let module =
        Module::new(engine(), bytes).map_err(|e| format!("not a valid WebAssembly module: {e}"))?;
    if let Some(import) = module.imports().next() {
        return Err(format!(
            "plugins may not import anything; this one imports {}.{}",
            import.module(),
            import.name()
        ));
    }
    let mut instance = PluginInstance::instantiate(&module, &[0; 32])?;
    instance.call(b"probe")?;
    Ok(())
}

/// Registers `bytes` under `name`; returns its SHA-256.
pub fn register(name: &str, bytes: &[u8]) -> Result<String, String> {
    if name.is_empty()
        || name.len() > 64
        || !name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    {
        return Err("plugin names are 1 to 64 of a-z, 0-9, '_' and '-'".into());
    }
    check(bytes)?;
    let module = Module::new(engine(), bytes).map_err(|e| e.to_string())?;
    let sha256 = sha256(bytes);
    registry()
        .write()
        .map_err(|_| "plugin registry is poisoned")?
        .insert(
            name.to_owned(),
            Arc::new(Registered {
                sha256: sha256.clone(),
                module,
            }),
        );
    Ok(sha256)
}

/// Registered plugins as (name, sha256), sorted by name.
pub fn registered() -> Vec<(String, String)> {
    let mut list: Vec<(String, String)> = registry()
        .read()
        .map(|r| {
            r.iter()
                .map(|(n, p)| (n.clone(), p.sha256.clone()))
                .collect()
        })
        .unwrap_or_default();
    list.sort();
    list
}

/// Registers every `*.wasm` (and, with the `wat` text format, `*.wat`)
/// file in `dir`, named after the file stem.
pub fn load_dir(dir: &std::path::Path) -> Result<Vec<(String, String)>, String> {
    let mut loaded = Vec::new();
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(loaded),
        Err(e) => return Err(format!("{}: {e}", dir.display())),
    };
    for entry in entries {
        let path = entry.map_err(|e| e.to_string())?.path();
        if path.extension().and_then(|e| e.to_str()) != Some("wasm") {
            continue;
        }
        let name = path
            .file_stem()
            .and_then(|s| s.to_str())
            .ok_or_else(|| format!("{}: unusable file name", path.display()))?
            .to_owned();
        let bytes = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let sha = register(&name, &bytes).map_err(|e| format!("{}: {e}", path.display()))?;
        loaded.push((name, sha));
    }
    loaded.sort();
    Ok(loaded)
}

struct State {
    limits: StoreLimits,
}

pub struct PluginInstance {
    store: Store<State>,
    memory: Memory,
    alloc: TypedFunc<i32, i32>,
    transform: TypedFunc<(i32, i32), i64>,
    reset: Option<TypedFunc<(), ()>>,
    key: [u8; 32],
}

impl PluginInstance {
    fn instantiate(module: &Module, key: &[u8; 32]) -> Result<Self, String> {
        let limits = StoreLimitsBuilder::new().memory_size(MEMORY_LIMIT).build();
        let mut store = Store::new(engine(), State { limits });
        store.limiter(|s| &mut s.limits);
        store.set_fuel(FUEL_PER_VALUE).map_err(|e| e.to_string())?;
        let linker = Linker::<State>::new(engine());
        let instance: Instance = linker
            .instantiate_and_start(&mut store, module)
            .map_err(|e| format!("cannot start the plugin: {e}"))?;
        let memory = instance
            .get_memory(&store, "memory")
            .ok_or("the plugin does not export `memory`")?;
        let alloc = instance
            .get_typed_func::<i32, i32>(&store, "cloak_alloc")
            .map_err(|_| "the plugin does not export cloak_alloc(i32) -> i32")?;
        let transform = instance
            .get_typed_func::<(i32, i32), i64>(&store, "cloak_transform")
            .map_err(|_| "the plugin does not export cloak_transform(i32, i32) -> i64")?;
        let reset = instance
            .get_typed_func::<(), ()>(&store, "cloak_reset")
            .ok();
        Ok(PluginInstance {
            store,
            memory,
            alloc,
            transform,
            reset,
            key: *key,
        })
    }

    /// Instantiates the registered plugin `name`, checking its pin.
    pub fn new(name: &str, sha256: &str, root: &RootKey, domain: &str) -> Result<Self, String> {
        let registered = registry()
            .read()
            .map_err(|_| "plugin registry is poisoned")?
            .get(name)
            .cloned()
            .ok_or_else(|| format!("plugin {name} is not installed"))?;
        if registered.sha256 != sha256 {
            return Err(format!(
                "plugin {name} is installed with sha256 {}, but the policy pins {sha256}",
                registered.sha256
            ));
        }
        let key = root.derive(Purpose::Plugin, &format!("{name}\0{domain}"));
        Self::instantiate(&registered.module, &key)
    }

    /// Runs the plugin on one value.
    pub fn call(&mut self, value: &[u8]) -> Result<Vec<u8>, String> {
        let trap = |e: wasmi::Error| format!("plugin failed: {e}");
        self.store.set_fuel(FUEL_PER_VALUE).map_err(trap)?;
        if let Some(reset) = &self.reset {
            reset.call(&mut self.store, ()).map_err(trap)?;
        }
        let len = 32 + value.len();
        let len32 = i32::try_from(len).map_err(|_| "value too large for the plugin")?;
        let ptr = self.alloc.call(&mut self.store, len32).map_err(trap)?;
        let mut input = Vec::with_capacity(len);
        input.extend_from_slice(&self.key);
        input.extend_from_slice(value);
        self.memory
            .write(&mut self.store, ptr as u32 as usize, &input)
            .map_err(|_| "the plugin's buffer is out of bounds")?;
        let packed = self
            .transform
            .call(&mut self.store, (ptr, len32))
            .map_err(trap)?;
        let out_ptr = (packed as u64 >> 32) as usize;
        let out_len = (packed as u64 & 0xffff_ffff) as usize;
        if out_len > MAX_OUTPUT {
            return Err("the plugin returned more than 1 MiB".into());
        }
        let mut out = vec![0u8; out_len];
        self.memory
            .read(&self.store, out_ptr, &mut out)
            .map_err(|_| "the plugin's output is out of bounds")?;
        if std::str::from_utf8(&out).is_err() {
            return Err("the plugin returned invalid UTF-8".into());
        }
        Ok(out)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Keyed digit shift: each ASCII digit d becomes (d + key[i % 32]) % 10.
    pub const DIGIT_SHIFT: &str = include_str!("../../../examples/plugins/digit_shift.wat");

    pub fn wasm(wat: &str) -> Vec<u8> {
        wat::parse_str(wat).unwrap()
    }

    #[test]
    fn runs_a_keyed_deterministic_plugin() {
        let bytes = wasm(DIGIT_SHIFT);
        let sha = register("digit_shift", &bytes).unwrap();
        let root = RootKey::from_bytes_for_testing([3; 32]);
        let mut a = PluginInstance::new("digit_shift", &sha, &root, "orders").unwrap();
        let out = a.call(b"PO-2026-0042").unwrap();
        assert_eq!(out.len(), 12);
        assert!(out.starts_with(b"PO-"));
        assert_ne!(out, b"PO-2026-0042");
        assert_eq!(
            a.call(b"PO-2026-0042").unwrap(),
            out,
            "deterministic within a run"
        );
        let mut other = PluginInstance::new("digit_shift", &sha, &root, "invoices").unwrap();
        assert_ne!(
            other.call(b"PO-2026-0042").unwrap(),
            out,
            "domains get different keys"
        );
        assert!(PluginInstance::new("digit_shift", &"0".repeat(64), &root, "orders").is_err());
        assert!(PluginInstance::new("missing", &sha, &root, "orders").is_err());
        assert!(
            registered()
                .iter()
                .any(|(n, s)| n == "digit_shift" && *s == sha)
        );
    }

    #[test]
    fn refuses_unsafe_or_broken_modules() {
        let imports = wasm(
            r#"(module (import "env" "now" (func (result i64))) (memory (export "memory") 1)
            (func (export "cloak_alloc") (param i32) (result i32) i32.const 0)
            (func (export "cloak_transform") (param i32 i32) (result i64) i64.const 0))"#,
        );
        assert!(check(&imports).unwrap_err().contains("import"));
        let looping = wasm(
            r#"(module (memory (export "memory") 1)
            (func (export "cloak_alloc") (param i32) (result i32) i32.const 0)
            (func (export "cloak_transform") (param i32 i32) (result i64) (loop (br 0)) i64.const 0))"#,
        );
        assert!(check(&looping).unwrap_err().contains("fuel"));
        let wild = wasm(
            r#"(module (memory (export "memory") 1)
            (func (export "cloak_alloc") (param i32) (result i32) i32.const 0)
            (func (export "cloak_transform") (param i32 i32) (result i64) i64.const 0x7fffffff00000010))"#,
        );
        assert!(check(&wild).unwrap_err().contains("out of bounds"));
        assert!(check(b"not wasm").is_err());
        assert!(register("Bad Name", &wasm(DIGIT_SHIFT)).is_err());
    }
}
