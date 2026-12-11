//! The wasmtime-backed runtime: engine, capability linker, budgets, and module
//! loading.
//!
//! This module is compiled only with the `runtime` crate feature. It owns the
//! three seams through [`Runtime::probe_builder`], [`Runtime::detector`], and
//! [`Runtime::transformer`], and implements [`ScriptHost`] for the CLI front
//! end.
//!
//! # Security model
//!
//! The manifest is the boundary. `Runtime::invoke` performs, in order:
//!
//! 1. manifest validation against [`API_VERSION`],
//! 2. import inspection: every `nosk_*` import is matched against the manifest
//!    and a denial is reported *before* instantiation,
//! 3. linker construction that only defines host functions the manifest
//!    grants,
//! 4. instantiation under a fresh [`Store`] with fuel, memory, and epoch
//!    deadlines,
//! 5. entry-point invocation with trap classification.
//!
//! A denied module therefore never executes a single guest instruction.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use nosk_common::{Error, HostState as HostLiveness, PortState, Protocol, Result};
use nosk_core::result::{HostResult, PortResult, Provenance, Service};
use nosk_core::ResponseEvidence;
use wasmtime::{
    Caller, Config, Engine, Linker, Memory, Module, OptLevel, Store, StoreLimits,
    StoreLimitsBuilder, Trap, TypedFunc,
};

use crate::manifest::{Capabilities, NetworkCapability};
use crate::{
    abi, Detector, ModuleKind, ModuleManifest, ProbeBuilder, ProbeContext, Registry, ScriptContext,
    ScriptHost, ScriptManifest, ScriptOutput, Transformer, API_VERSION, DEFAULT_MAX_OUTPUT_BYTES,
    PRIORITY_OVERRIDE_THRESHOLD,
};

/// How long the epoch ticker waits between increments.
///
/// Wall-clock budgets are expressed as a number of ticks, so this is the
/// resolution of the deadline: a 5-second budget expires after 500 ticks.
const EPOCH_TICK: Duration = Duration::from_millis(10);

/// Runtime tuning knobs.
#[derive(Clone, Debug)]
pub struct RuntimeConfig {
    /// Directories [`Runtime::open_default`] scans for `*.wasm` modules.
    pub script_dirs: Vec<PathBuf>,
    /// Largest JSON document a guest may publish in one invocation.
    ///
    /// Defaults to [`DEFAULT_MAX_OUTPUT_BYTES`]. A module that emits more fails
    /// with a wasm error rather than exhausting host memory.
    pub max_output_bytes: usize,
    /// Whether a manifest that declares `sha256` must match the module bytes.
    ///
    /// Defaults to `true`; turning it off is intended for development only.
    pub verify_sha256: bool,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            script_dirs: default_script_dirs(),
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            verify_sha256: true,
        }
    }
}

/// Return the default script directories: `$NOSK_SCRIPT_DIR`, then
/// `packs/scripts` relative to the working directory.
fn default_script_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(dir) = std::env::var_os("NOSK_SCRIPT_DIR") {
        dirs.push(PathBuf::from(dir));
    }
    dirs.push(PathBuf::from("packs/scripts"));
    dirs
}

/// A compiled module plus the manifest that governs it.
///
/// Produced by [`Runtime::load_module`] (and friends). The typed seam APIs
/// refuse a module whose [`ModuleKind`] does not match the seam, so a detector
/// cannot be run as a transformer by mistake.
#[derive(Clone)]
pub struct LoadedModule {
    module: Module,
    manifest: ModuleManifest,
}

impl LoadedModule {
    /// Return the module manifest.
    pub fn manifest(&self) -> &ModuleManifest {
        &self.manifest
    }

    /// Return the module name.
    pub fn name(&self) -> &str {
        &self.manifest.name
    }

    /// Return the seam this module implements.
    pub fn kind(&self) -> ModuleKind {
        self.manifest.kind
    }

    /// Return the manifest priority. Probe builders above
    /// [`PRIORITY_OVERRIDE_THRESHOLD`] override built-in probes.
    pub fn priority(&self) -> u16 {
        self.manifest.priority
    }

    /// Return `true` when this probe builder may override built-in probes.
    pub fn overrides_builtins(&self) -> bool {
        self.manifest.kind == ModuleKind::ProbeBuilder
            && self.manifest.priority > PRIORITY_OVERRIDE_THRESHOLD
    }
}

impl std::fmt::Debug for LoadedModule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoadedModule")
            .field("name", &self.manifest.name)
            .field("kind", &self.manifest.kind)
            .finish_non_exhaustive()
    }
}

/// The wasmtime-backed extension runtime.
///
/// Construction creates one [`Engine`] (which caches compilation artefacts) and
/// one background epoch ticker shared by every invocation. Each invocation gets
/// a fresh [`Store`] so fuel and memory budgets reset, and epoch deadlines make
/// wall-clock budgets enforceable even for code that allocates nothing.
pub struct Runtime {
    engine: Engine,
    config: RuntimeConfig,
    registry: Registry,
    cache: Mutex<HashMap<PathBuf, Module>>,
    // The ticker is kept alive for the lifetime of the runtime; it is dropped
    // (and its thread joined) with the runtime.
    _ticker: EpochTicker,
}

impl std::fmt::Debug for Runtime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Runtime")
            .field("registry_len", &self.registry.len())
            .field("max_output_bytes", &self.config.max_output_bytes)
            .finish_non_exhaustive()
    }
}

impl Runtime {
    /// Create a runtime with no modules loaded.
    pub fn new() -> Result<Self> {
        Self::with_config(RuntimeConfig::default())
    }

    /// Create a runtime with explicit tuning.
    pub fn with_config(config: RuntimeConfig) -> Result<Self> {
        let mut engine_config = Config::new();
        engine_config.consume_fuel(true);
        engine_config.epoch_interruption(true);
        engine_config.cranelift_opt_level(OptLevel::Speed);
        engine_config.max_wasm_stack(1024 * 1024);
        let engine = Engine::new(&engine_config)
            .map_err(|error| Error::Wasm(format!("cannot create wasmtime engine: {error}")))?;
        let ticker = EpochTicker::start(engine.clone())?;
        Ok(Self {
            engine,
            config,
            registry: Registry::new(),
            cache: Mutex::new(HashMap::new()),
            _ticker: ticker,
        })
    }

    /// Create a runtime and load the default script directories.
    ///
    /// Missing directories are ignored. A directory that exists but contains an
    /// invalid module manifest produces a warning and is skipped as a whole;
    /// use [`Runtime::load_dir`] to get a hard error instead.
    pub fn open_default() -> Result<Self> {
        let mut runtime = Self::new()?;
        for dir in runtime.config.script_dirs.clone() {
            if !dir.is_dir() {
                continue;
            }
            match runtime.load_dir(&dir) {
                Ok(loaded) => {
                    tracing::debug!(directory = %dir.display(), loaded, "loaded wasm script modules");
                }
                Err(error) => {
                    tracing::warn!(
                        directory = %dir.display(),
                        error = %error,
                        "skipping wasm script directory"
                    );
                }
            }
        }
        Ok(runtime)
    }

    /// Return the tuning this runtime was built with.
    pub fn config(&self) -> &RuntimeConfig {
        &self.config
    }

    /// Return the script registry.
    pub fn registry(&self) -> &Registry {
        &self.registry
    }

    /// Register a module path under its manifest name.
    pub fn register(&mut self, manifest: ModuleManifest, path: PathBuf) {
        self.registry.register(manifest, path);
    }

    /// Load every `*.wasm` module in `dir` together with its sidecar manifest.
    pub fn load_dir(&mut self, dir: &Path) -> Result<usize> {
        self.registry.load_dir(dir)
    }

    /// Iterate over registered module names.
    pub fn names(&self) -> impl Iterator<Item = &str> + '_ {
        self.registry.names()
    }

    /// Compile a module from a path and its `<stem>.manifest.toml` sidecar.
    ///
    /// `.wasm` files are compiled as WebAssembly binaries. UTF-8 text that
    /// starts with `(module` is compiled as WAT when the `wat` feature is
    /// enabled, which is how the shipped examples are loaded.
    pub fn load_module(&self, path: &Path) -> Result<LoadedModule> {
        let manifest = ScriptManifest::from_sidecar(path)?.into_module_manifest();
        self.load_module_with_manifest(path, manifest)
    }

    /// Compile a module from a path with an explicit manifest.
    pub fn load_module_with_manifest(
        &self,
        path: &Path,
        manifest: ModuleManifest,
    ) -> Result<LoadedModule> {
        if let Some(module) = self.cached_module(path) {
            return Ok(LoadedModule { module, manifest });
        }
        let bytes = std::fs::read(path).map_err(|error| {
            Error::Wasm(format!("cannot read module {}: {error}", path.display()))
        })?;
        let loaded = self.load_module_bytes(&bytes, manifest)?;
        self.remember_module(path, loaded.module.clone());
        Ok(loaded)
    }

    /// Compile a module from bytes with an explicit manifest.
    pub fn load_module_bytes(
        &self,
        bytes: &[u8],
        mut manifest: ModuleManifest,
    ) -> Result<LoadedModule> {
        manifest.validate()?;
        let module = self.compile(bytes, &manifest.name)?;
        if self.config.verify_sha256 {
            verify_module_hash(&mut manifest, bytes)?;
        } else if manifest.sha256.is_empty() {
            manifest.sha256 = module_sha256(bytes);
        }
        Ok(LoadedModule { module, manifest })
    }

    /// Compile a module from WAT text with an explicit manifest.
    pub fn load_module_wat(&self, wat: &str, mut manifest: ModuleManifest) -> Result<LoadedModule> {
        manifest.validate()?;
        let module = Module::new(&self.engine, wat).map_err(|error| {
            Error::Wasm(format!(
                "cannot compile module '{}': {error}",
                manifest.name
            ))
        })?;
        if self.config.verify_sha256 {
            verify_module_hash(&mut manifest, wat.as_bytes())?;
        } else if manifest.sha256.is_empty() {
            manifest.sha256 = module_sha256(wat.as_bytes());
        }
        Ok(LoadedModule { module, manifest })
    }

    /// Look a registered module up by name and compile it.
    pub fn get(&self, name: &str) -> Result<LoadedModule> {
        let (manifest, path) = self
            .registry
            .get(name)
            .ok_or_else(|| Error::Wasm(format!("unknown script module '{name}'")))?;
        self.load_module_with_manifest(path, manifest.clone())
    }

    /// Bind a compiled module to the probe-builder seam.
    pub fn probe_builder<'a>(&'a self, module: &'a LoadedModule) -> Result<ProbeBuilder<'a>> {
        expect_kind(module, ModuleKind::ProbeBuilder)?;
        Ok(ProbeBuilder::new(self, module))
    }

    /// Bind a compiled module to the detector seam.
    pub fn detector<'a>(&'a self, module: &'a LoadedModule) -> Result<Detector<'a>> {
        expect_kind(module, ModuleKind::Detector)?;
        Ok(Detector::new(self, module))
    }

    /// Bind a compiled module to the transformer seam.
    pub fn transformer<'a>(&'a self, module: &'a LoadedModule) -> Result<Transformer<'a>> {
        expect_kind(module, ModuleKind::Transformer)?;
        Ok(Transformer::new(self, module))
    }

    /// Return the runtime name, `wasmtime`.
    pub fn runtime_name(&self) -> &'static str {
        "wasmtime"
    }

    fn compile(&self, bytes: &[u8], name: &str) -> Result<Module> {
        match Module::new(&self.engine, bytes) {
            Ok(module) => Ok(module),
            Err(binary_error) => {
                if let Ok(text) = std::str::from_utf8(bytes) {
                    if text.trim_start().starts_with("(module") {
                        return Module::new(&self.engine, text).map_err(|error| {
                            Error::Wasm(format!("cannot compile module '{name}': {error}"))
                        });
                    }
                }
                Err(Error::Wasm(format!(
                    "cannot compile module '{name}': {binary_error}"
                )))
            }
        }
    }

    fn cached_module(&self, path: &Path) -> Option<Module> {
        let cache = match self.cache.lock() {
            Ok(cache) => cache,
            Err(poisoned) => poisoned.into_inner(),
        };
        cache.get(path).cloned()
    }

    fn remember_module(&self, path: &Path, module: Module) {
        let mut cache = match self.cache.lock() {
            Ok(cache) => cache,
            Err(poisoned) => poisoned.into_inner(),
        };
        cache.insert(path.to_path_buf(), module);
    }

    /// Instantiate and execute one entry point under the module's budgets.
    ///
    /// Returns the JSON document the guest published with `nosk_emit`, or
    /// `None` when the guest emitted nothing.
    pub(crate) fn invoke(
        &self,
        module: &LoadedModule,
        entry: &'static str,
        input: Vec<u8>,
        banner: Vec<u8>,
    ) -> Result<Option<Vec<u8>>> {
        let manifest = &module.manifest;
        manifest.validate()?;
        check_imports(&module.module, manifest)?;

        let capabilities = &manifest.capabilities;
        let mut store = Store::new(
            &self.engine,
            HostState::new(
                input,
                banner,
                capabilities.clone(),
                self.config.max_output_bytes,
            ),
        );
        store.limiter(|state| &mut state.limits);
        store.set_fuel(capabilities.fuel_limit()).map_err(|error| {
            Error::Wasm(format!(
                "cannot set fuel budget for module '{}': {error}",
                manifest.name
            ))
        })?;
        store.set_epoch_deadline(wall_clock_ticks(
            capabilities.wall_clock_limit(manifest.kind),
        ));

        let linker = build_linker(&self.engine, capabilities)?;
        let instance = linker
            .instantiate(&mut store, &module.module)
            .map_err(|error| instantiation_error(manifest, capabilities, &error.to_string()))?;
        let function: TypedFunc<(), i32> =
            instance
                .get_typed_func(&mut store, entry)
                .map_err(|error| {
                    Error::Wasm(format!(
                        "module '{}' does not export a `{entry}` entry point: {error}",
                        manifest.name
                    ))
                })?;
        let status = function
            .call(&mut store, ())
            .map_err(|error| trap_error(manifest, capabilities, &error))?;
        for record in &store.data().audit {
            tracing::debug!(module = %manifest.name, audit = %record, "wasm capability audit");
        }
        if status != abi::NOSK_OK {
            return Err(Error::Wasm(format!(
                "module '{}' entry point `{entry}` returned status {status}",
                manifest.name
            )));
        }
        Ok(store.data().output.clone())
    }
}

impl ScriptHost for Runtime {
    fn run(&self, manifest: &ModuleManifest, context: &ScriptContext) -> Result<Vec<ScriptOutput>> {
        manifest.validate()?;
        let module = self.get(&manifest.name)?;
        match module.kind() {
            ModuleKind::Detector => {
                let host = legacy_host_result(context);
                let port = host.ports.first().cloned();
                let findings = match port {
                    Some(port) => {
                        let address = parse_legacy_address(&context.host);
                        self.detector(&module)?.detect(address, &port)?
                    }
                    None => Vec::new(),
                };
                Ok(findings
                    .into_iter()
                    .map(|finding| ScriptOutput {
                        script: manifest.name.clone(),
                        kind: finding.kind,
                        output: finding.output,
                        cve: finding.cve,
                        severity: finding.severity,
                    })
                    .collect())
            }
            ModuleKind::ProbeBuilder => {
                let context = legacy_probe_context(context);
                let payload = self.probe_builder(&module)?.build(&context)?;
                Ok(payload
                    .map(|payload| ScriptOutput {
                        script: manifest.name.clone(),
                        kind: "probe_payload".to_string(),
                        output: format!(
                            "{} payload bytes, flags {:#06x}",
                            payload.bytes.len(),
                            payload.flags
                        ),
                        cve: None,
                        severity: None,
                    })
                    .into_iter()
                    .collect())
            }
            ModuleKind::Transformer => {
                let host = legacy_host_result(context);
                let transformed = self.transformer(&module)?.transform(&host)?;
                Ok(vec![ScriptOutput {
                    script: manifest.name.clone(),
                    kind: "transform".to_string(),
                    output: format!("host {} rewritten to {}", host.addr, transformed.addr),
                    cve: None,
                    severity: None,
                }])
            }
        }
    }

    fn runtime(&self) -> &'static str {
        self.runtime_name()
    }
}

/// State carried by every [`Store`] for the lifetime of one invocation.
pub(crate) struct HostState {
    input: Vec<u8>,
    banner: Vec<u8>,
    output: Option<Vec<u8>>,
    limits: StoreLimits,
    capabilities: Capabilities,
    max_output_bytes: usize,
    audit: Vec<String>,
}

impl HostState {
    pub(crate) fn new(
        input: Vec<u8>,
        banner: Vec<u8>,
        capabilities: Capabilities,
        max_output_bytes: usize,
    ) -> Self {
        let limits = StoreLimitsBuilder::new()
            .memory_size(capabilities.memory_limit() as usize)
            .table_elements(10_000)
            .instances(1)
            .tables(1)
            .memories(1)
            .build();
        Self {
            input,
            banner,
            output: None,
            limits,
            capabilities,
            max_output_bytes,
            audit: Vec::new(),
        }
    }
}

impl std::fmt::Debug for HostState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostState")
            .field("input_len", &self.input.len())
            .field("banner_len", &self.banner.len())
            .field("output_len", &self.output.as_ref().map(Vec::len))
            .field("capabilities", &self.capabilities)
            .finish_non_exhaustive()
    }
}

/// The capability a gated host function requires.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RequiredCapability {
    Network(NetworkCapability),
    Filesystem,
}

impl RequiredCapability {
    fn describe(self) -> &'static str {
        match self {
            Self::Network(NetworkCapability::Tcp) => "network = [\"tcp\"]",
            Self::Network(NetworkCapability::Udp) => "network = [\"udp\"]",
            Self::Network(NetworkCapability::Dns) => "network = [\"dns\"]",
            Self::Network(NetworkCapability::Icmp) => "network = [\"icmp\"]",
            Self::Filesystem => "fs = true",
        }
    }
}

/// Return the capability a gated function needs, or `None` for a function that
/// is always available.
fn required_capability(function: &str) -> Option<RequiredCapability> {
    match function {
        abi::HOST_TCP_CONNECT => Some(RequiredCapability::Network(NetworkCapability::Tcp)),
        abi::HOST_UDP_SEND => Some(RequiredCapability::Network(NetworkCapability::Udp)),
        abi::HOST_DNS_LOOKUP => Some(RequiredCapability::Network(NetworkCapability::Dns)),
        abi::HOST_FS_READ => Some(RequiredCapability::Filesystem),
        _ => None,
    }
}

fn is_base_function(function: &str) -> bool {
    matches!(
        function,
        abi::HOST_ABI_VERSION
            | abi::HOST_INPUT_LEN
            | abi::HOST_INPUT
            | abi::HOST_BANNER_LEN
            | abi::HOST_BANNER
            | abi::HOST_EMIT
            | abi::HOST_LOG
    )
}

fn capability_granted(capabilities: &Capabilities, required: RequiredCapability) -> bool {
    match required {
        RequiredCapability::Network(capability) => capabilities.allows_network(capability),
        RequiredCapability::Filesystem => capabilities.fs,
    }
}

/// Inspect the module imports and fail before instantiation when a capability
/// is not granted.
fn check_imports(module: &Module, manifest: &ModuleManifest) -> Result<()> {
    for import in module.imports() {
        let module_name = import.module();
        let name = import.name();
        if module_name == abi::HOST_MODULE {
            if let Some(required) = required_capability(name) {
                if !capability_granted(&manifest.capabilities, required) {
                    return Err(Error::Wasm(format!(
                        "capability denied: module '{}' imports `{name}`, which requires {} in \
                         its manifest (capabilities are deny-by-default)",
                        manifest.name,
                        required.describe()
                    )));
                }
            } else if !is_base_function(name) {
                return Err(Error::Wasm(format!(
                    "module '{}' imports unknown host function `{name}`",
                    manifest.name
                )));
            }
        } else if module_name.starts_with("wasi") {
            return Err(Error::Wasm(format!(
                "module '{}' imports WASI (`{module_name}::{name}`), which this runtime does not \
                 provide; WASM extension modules are freestanding",
                manifest.name
            )));
        } else {
            return Err(Error::Wasm(format!(
                "module '{}' imports unknown module `{module_name}` (only `{}` is provided)",
                manifest.name,
                abi::HOST_MODULE
            )));
        }
    }
    Ok(())
}

/// Build a linker that only declares the host functions the manifest grants.
fn build_linker(engine: &Engine, capabilities: &Capabilities) -> Result<Linker<HostState>> {
    let mut linker: Linker<HostState> = Linker::new(engine);
    let describe =
        |error: wasmtime::Error| Error::Wasm(format!("cannot define wasm host functions: {error}"));

    linker
        .func_wrap(
            abi::HOST_MODULE,
            abi::HOST_ABI_VERSION,
            |_: Caller<'_, HostState>| -> i32 { API_VERSION as i32 },
        )
        .map_err(describe)?;
    linker
        .func_wrap(
            abi::HOST_MODULE,
            abi::HOST_INPUT_LEN,
            |caller: Caller<'_, HostState>| -> i32 { clamp_len(caller.data().input.len()) },
        )
        .map_err(describe)?;
    linker
        .func_wrap(
            abi::HOST_MODULE,
            abi::HOST_INPUT,
            |mut caller: Caller<'_, HostState>, pointer: i32| -> i32 {
                let input = caller.data().input.clone();
                copy_into_guest(&mut caller, pointer, &input)
            },
        )
        .map_err(describe)?;
    linker
        .func_wrap(
            abi::HOST_MODULE,
            abi::HOST_BANNER_LEN,
            |caller: Caller<'_, HostState>| -> i32 { clamp_len(caller.data().banner.len()) },
        )
        .map_err(describe)?;
    linker
        .func_wrap(
            abi::HOST_MODULE,
            abi::HOST_BANNER,
            |mut caller: Caller<'_, HostState>, pointer: i32| -> i32 {
                let banner = caller.data().banner.clone();
                copy_into_guest(&mut caller, pointer, &banner)
            },
        )
        .map_err(describe)?;
    linker
        .func_wrap(
            abi::HOST_MODULE,
            abi::HOST_EMIT,
            |mut caller: Caller<'_, HostState>, pointer: i32, length: i32| -> i32 {
                if length < 0 || length as usize > caller.data().max_output_bytes {
                    return abi::NOSK_ERR;
                }
                let Some(bytes) = read_from_guest(&mut caller, pointer, length) else {
                    return abi::NOSK_ERR;
                };
                caller.data_mut().output = Some(bytes);
                abi::NOSK_OK
            },
        )
        .map_err(describe)?;
    linker
        .func_wrap(
            abi::HOST_MODULE,
            abi::HOST_LOG,
            |mut caller: Caller<'_, HostState>, level: i32, pointer: i32, length: i32| {
                let capped = length.clamp(0, 4096);
                let Some(bytes) = read_from_guest(&mut caller, pointer, capped) else {
                    return;
                };
                let message = String::from_utf8_lossy(&bytes);
                match level {
                    0 => tracing::error!(target: "nosk_wasm", module = %caller.data().audit_label(), "{message}"),
                    1 => tracing::warn!(target: "nosk_wasm", "{message}"),
                    2 => tracing::info!(target: "nosk_wasm", "{message}"),
                    _ => tracing::debug!(target: "nosk_wasm", "{message}"),
                }
            },
        )
        .map_err(describe)?;

    if capabilities.allows_network(NetworkCapability::Tcp) {
        linker
            .func_wrap(
                abi::HOST_MODULE,
                abi::HOST_TCP_CONNECT,
                |mut caller: Caller<'_, HostState>,
                 host_ptr: i32,
                 host_len: i32,
                 port: i32,
                 tls: i32|
                 -> i32 {
                    let Some(bytes) = read_from_guest(&mut caller, host_ptr, host_len) else {
                        return abi::NOSK_ERR;
                    };
                    let host = String::from_utf8_lossy(&bytes).into_owned();
                    caller
                        .data_mut()
                        .audit
                        .push(format!("tcp_connect host={host} port={port} tls={tls}"));
                    abi::NOSK_ERR_UNSUPPORTED
                },
            )
            .map_err(describe)?;
    }
    if capabilities.allows_network(NetworkCapability::Udp) {
        linker
            .func_wrap(
                abi::HOST_MODULE,
                abi::HOST_UDP_SEND,
                |mut caller: Caller<'_, HostState>,
                 host_ptr: i32,
                 host_len: i32,
                 port: i32,
                 data_ptr: i32,
                 data_len: i32|
                 -> i32 {
                    let Some(bytes) = read_from_guest(&mut caller, host_ptr, host_len) else {
                        return abi::NOSK_ERR;
                    };
                    let host = String::from_utf8_lossy(&bytes).into_owned();
                    caller.data_mut().audit.push(format!(
                        "udp_send host={host} port={port} bytes={}",
                        data_len.max(0)
                    ));
                    let _ = data_ptr;
                    abi::NOSK_ERR_UNSUPPORTED
                },
            )
            .map_err(describe)?;
    }
    if capabilities.allows_network(NetworkCapability::Dns) {
        linker
            .func_wrap(
                abi::HOST_MODULE,
                abi::HOST_DNS_LOOKUP,
                |mut caller: Caller<'_, HostState>, name_ptr: i32, name_len: i32| -> i32 {
                    let Some(bytes) = read_from_guest(&mut caller, name_ptr, name_len) else {
                        return abi::NOSK_ERR;
                    };
                    let name = String::from_utf8_lossy(&bytes).into_owned();
                    caller
                        .data_mut()
                        .audit
                        .push(format!("dns_lookup name={name}"));
                    abi::NOSK_ERR_UNSUPPORTED
                },
            )
            .map_err(describe)?;
    }
    if capabilities.fs {
        linker
            .func_wrap(
                abi::HOST_MODULE,
                abi::HOST_FS_READ,
                |mut caller: Caller<'_, HostState>,
                 path_ptr: i32,
                 path_len: i32,
                 buffer_ptr: i32,
                 buffer_len: i32|
                 -> i32 {
                    let Some(bytes) = read_from_guest(&mut caller, path_ptr, path_len) else {
                        return abi::NOSK_ERR;
                    };
                    let path = String::from_utf8_lossy(&bytes).into_owned();
                    caller.data_mut().audit.push(format!(
                        "fs_read path={path} buffer_ptr={buffer_ptr} buffer_len={buffer_len}"
                    ));
                    abi::NOSK_ERR_UNSUPPORTED
                },
            )
            .map_err(describe)?;
    }
    Ok(linker)
}

impl HostState {
    /// A short label used in log lines; the module name is added by the caller.
    fn audit_label(&self) -> &'static str {
        "wasm-guest"
    }
}

fn clamp_len(length: usize) -> i32 {
    i32::try_from(length).unwrap_or(i32::MAX)
}

fn wall_clock_ticks(budget: Duration) -> u64 {
    let tick = EPOCH_TICK.as_millis().max(1) as u64;
    let millis = budget.as_millis().max(1) as u64;
    millis.div_ceil(tick).max(1)
}

fn read_from_guest(
    caller: &mut Caller<'_, HostState>,
    pointer: i32,
    length: i32,
) -> Option<Vec<u8>> {
    if pointer < 0 || length < 0 {
        return None;
    }
    let memory = guest_memory(caller)?;
    let start = pointer as usize;
    let end = start.checked_add(length as usize)?;
    let data = memory.data(&*caller);
    data.get(start..end).map(<[u8]>::to_vec)
}

fn copy_into_guest(caller: &mut Caller<'_, HostState>, pointer: i32, bytes: &[u8]) -> i32 {
    if pointer < 0 {
        return abi::NOSK_ERR;
    }
    let Some(memory) = guest_memory(caller) else {
        return abi::NOSK_ERR;
    };
    let start = pointer as usize;
    let Some(end) = start.checked_add(bytes.len()) else {
        return abi::NOSK_ERR;
    };
    let data = memory.data_mut(&mut *caller);
    let Some(destination) = data.get_mut(start..end) else {
        return abi::NOSK_ERR;
    };
    destination.copy_from_slice(bytes);
    clamp_len(bytes.len())
}

fn guest_memory(caller: &mut Caller<'_, HostState>) -> Option<Memory> {
    caller
        .get_export("memory")
        .and_then(wasmtime::Extern::into_memory)
}

fn instantiation_error(
    manifest: &ModuleManifest,
    capabilities: &Capabilities,
    text: &str,
) -> Error {
    let lowered = text.to_ascii_lowercase();
    if lowered.contains("memory") && (lowered.contains("limit") || lowered.contains("minimum")) {
        return Error::Wasm(format!(
            "memory limit exceeded for module '{}' (max_memory = {} bytes): {text}",
            manifest.name,
            capabilities.memory_limit()
        ));
    }
    Error::Wasm(format!(
        "cannot instantiate module '{}': {text}",
        manifest.name
    ))
}

fn trap_error(
    manifest: &ModuleManifest,
    capabilities: &Capabilities,
    error: &wasmtime::Error,
) -> Error {
    if let Some(trap) = error.downcast_ref::<Trap>() {
        match trap {
            Trap::OutOfFuel => {
                return Error::Wasm(format!(
                    "module '{}' exceeded its fuel budget (max_fuel = {} instructions)",
                    manifest.name,
                    capabilities.fuel_limit()
                ));
            }
            Trap::Interrupt => {
                return Error::Wasm(format!(
                    "module '{}' exceeded its wall-clock budget ({} ms)",
                    manifest.name,
                    capabilities.wall_clock_limit(manifest.kind).as_millis()
                ));
            }
            _ => {}
        }
    }
    Error::Wasm(format!(
        "module '{}' trapped while running: {error}",
        manifest.name
    ))
}

fn expect_kind(module: &LoadedModule, expected: ModuleKind) -> Result<()> {
    if module.kind() != expected {
        return Err(Error::Wasm(format!(
            "module '{}' is a {} module, not a {} module",
            module.name(),
            module.kind(),
            expected
        )));
    }
    Ok(())
}

fn module_sha256(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    use std::fmt::Write as _;
    let digest = Sha256::digest(bytes);
    let mut rendered = String::with_capacity(digest.len() * 2);
    for byte in digest {
        // Writing to a String cannot fail.
        let _ = write!(rendered, "{byte:02x}");
    }
    rendered
}

fn verify_module_hash(manifest: &mut ModuleManifest, bytes: &[u8]) -> Result<()> {
    let actual = module_sha256(bytes);
    if manifest.sha256.is_empty() {
        manifest.sha256 = actual;
        return Ok(());
    }
    if manifest.sha256.eq_ignore_ascii_case(&actual) {
        return Ok(());
    }
    Err(Error::Wasm(format!(
        "module '{}' sha256 mismatch: manifest declares {}, module bytes hash to {actual}",
        manifest.name, manifest.sha256
    )))
}

fn parse_legacy_address(host: &str) -> IpAddr {
    host.parse().unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
}

/// Build the legacy [`PortResult`] view used by [`ScriptHost::run`].
fn legacy_port_result(context: &ScriptContext) -> PortResult {
    let protocol = match context.proto.to_ascii_lowercase().as_str() {
        "udp" => Protocol::Udp,
        "sctp" => Protocol::Sctp,
        "icmp" => Protocol::Icmp,
        _ => Protocol::Tcp,
    };
    let service = context.service.as_ref().map(|name| Service {
        name: name.clone(),
        banner: context
            .banner
            .as_ref()
            .map(|banner| String::from_utf8_lossy(banner).into_owned()),
        confidence: 50,
        ..Service::default()
    });
    let mut evidence = ResponseEvidence::timeout("wasm_script", Duration::ZERO);
    evidence.raw = context.banner.clone().unwrap_or_default();
    PortResult {
        port: context.port,
        proto: protocol,
        state: PortState::Open,
        service,
        rtt: None,
        evidence,
        provenance: Provenance::Enriched {
            provider: "wasm".to_string(),
        },
    }
}

/// Build the legacy [`HostResult`] view used by [`ScriptHost::run`].
fn legacy_host_result(context: &ScriptContext) -> HostResult {
    let mut host = HostResult::new(parse_legacy_address(&context.host), HostLiveness::Up);
    host.hostname = context.service.clone();
    if context.port != 0 {
        host.upsert_port(legacy_port_result(context));
    }
    host
}

/// Build the legacy [`ProbeContext`] view used by [`ScriptHost::run`].
fn legacy_probe_context(context: &ScriptContext) -> ProbeContext {
    ProbeContext {
        host: context.host.clone(),
        port: context.port,
        proto: context.proto.clone(),
        technique: "unknown".to_string(),
        attempt: 1,
        args: context.args.clone(),
    }
}

/// Background epoch ticker shared by every invocation of one [`Runtime`].
///
/// wasmtime's epoch interruption is the only reliable way to stop a guest that
/// never consumes fuel (for example one spinning in a host-function-free loop
/// that the compiler folded). Each store sets a deadline expressed in ticks.
struct EpochTicker {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl EpochTicker {
    fn start(engine: Engine) -> Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let handle = thread::Builder::new()
            .name("nosk-wasm-epoch".to_string())
            .spawn(move || {
                while !stop_flag.load(Ordering::Relaxed) {
                    thread::sleep(EPOCH_TICK);
                    if stop_flag.load(Ordering::Relaxed) {
                        break;
                    }
                    engine.increment_epoch();
                }
            })
            .map_err(|error| Error::Wasm(format!("cannot spawn wasm epoch ticker: {error}")))?;
        Ok(Self {
            stop,
            handle: Some(handle),
        })
    }
}

impl Drop for EpochTicker {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}
