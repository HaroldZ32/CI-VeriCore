#[allow(unsafe_code)]
#[cxx::bridge(namespace = "vericore::bridge")]
pub mod bridge {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum FfiPortDirection {
        Input,
        Output,
        Inout,
        Ref,
        Interface,
        Unknown,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum FfiLogicValueKind {
        TwoState,
        FourState,
        Unknown,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum FfiClkRstRole {
        Clock,
        AsyncResetActiveLow,
        AsyncResetActiveHigh,
        SyncReset,
        Data,
        Unknown,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum FfiSymbolKind {
        Module,
        Port,
        Net,
        Variable,
        Parameter,
        Localparam,
        Instance,
        TypeDef,
        Package,
        Function,
        Task,
        Unknown,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum FfiRefContext {
        Read,
        Write,
        PortBinding,
        Instantiation,
        TypeRef,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum FfiDiagSeverity {
        Error,
        Warning,
        Info,
        Hint,
    }

    #[derive(Clone, Debug)]
    struct FfiSourceSpan {
        file: String,
        start_line: u32,
        start_col: u32,
        end_line: u32,
        end_col: u32,
    }

    #[derive(Clone, Debug)]
    struct FfiPortSummary {
        name: String,
        direction: FfiPortDirection,
        width: u32,
        msb: i64,
        lsb: i64,
        is_signed: bool,
        logic_kind: FfiLogicValueKind,
        type_text: String,
        span: FfiSourceSpan,
    }

    #[derive(Clone, Debug)]
    struct FfiBitFeedthrough {
        in_port: String,
        in_msb: u32,
        in_lsb: u32,
        out_port: String,
        out_msb: u32,
        out_lsb: u32,
    }

    #[derive(Clone, Debug)]
    struct FfiPortClkRst {
        port_name: String,
        role: FfiClkRstRole,
    }

    #[derive(Clone, Debug)]
    struct FfiConstPortSlice {
        port_name: String,
        msb: u32,
        lsb: u32,
        const_value: String,
    }

    #[derive(Clone, Debug)]
    struct FfiParamDecl {
        name: String,
        type_text: String,
        default_expr: String,
    }

    #[derive(Clone, Debug)]
    struct FfiModuleStub {
        children: Vec<String>,
        packages: Vec<String>,
        module_name: String,
        parameters: Vec<FfiParamDecl>,
        ports: Vec<FfiPortSummary>,
        has_raw_header_sv: bool,
        raw_header_sv: String,
    }

    #[derive(Clone, Debug)]
    struct FfiKeyValue {
        key: String,
        value: String,
    }

    #[derive(Clone, Debug)]
    struct FfiNetDecl {
        name: String,
        width: u32,
        is_signed: bool,
        logic_kind: FfiLogicValueKind,
        span: FfiSourceSpan,
    }

    #[derive(Clone, Debug)]
    struct FfiPortConnection {
        port_name: String,
        expr_text: String,
        has_connected_signal: bool,
        connected_signal: String,
        span: FfiSourceSpan,
    }

    #[derive(Clone, Debug)]
    struct FfiChildInstance {
        instance_name: String,
        module_name: String,
        param_overrides: Vec<FfiKeyValue>,
        connections: Vec<FfiPortConnection>,
        span: FfiSourceSpan,
    }

    #[derive(Clone, Debug)]
    struct FfiBitDriverEdge {
        driver_hier: String,
        target_net: String,
        msb: u32,
        lsb: u32,
        is_sequential: bool,
        span: FfiSourceSpan,
    }

    #[derive(Clone, Debug)]
    struct FfiBitLoadEdge {
        source_net: String,
        msb: u32,
        lsb: u32,
        consumer: String,
        span: FfiSourceSpan,
    }

    #[derive(Clone, Debug)]
    struct FfiSymbolDef {
        id: u64,
        name: String,
        kind: FfiSymbolKind,
        type_text: String,
        resolved_width: u32,
        span: FfiSourceSpan,
    }

    #[derive(Clone, Debug)]
    struct FfiSymbolRef {
        target_name: String,
        has_target_symbol_id: bool,
        target_symbol_id: u64,
        context: FfiRefContext,
        span: FfiSourceSpan,
    }

    #[derive(Clone, Debug)]
    struct FfiDiagnostic {
        code: String,
        severity: FfiDiagSeverity,
        message: String,
        span: FfiSourceSpan,
        has_hier_path: bool,
        hier_path: String,
        source: String,
    }

    #[derive(Clone, Debug)]
    struct FfiLintIlm {
        schema_version: u32,
        module_name: String,
        param_hash: u64,
        interface_hash: u64,
        summary_hash: u64,
        ports: Vec<FfiPortSummary>,
        feedthroughs: Vec<FfiBitFeedthrough>,
        clock_reset_roles: Vec<FfiPortClkRst>,
        const_outputs: Vec<FfiConstPortSlice>,
        internal_bbox_refs: Vec<String>,
    }

    #[derive(Clone, Debug)]
    struct FfiModuleIr {
        module_name: String,
        param_hash: u64,
        source_file: String,
        span: FfiSourceSpan,
        ilm: FfiLintIlm,
        instances: Vec<FfiChildInstance>,
        nets: Vec<FfiNetDecl>,
        drivers: Vec<FfiBitDriverEdge>,
        loads: Vec<FfiBitLoadEdge>,
        symbols: Vec<FfiSymbolDef>,
        references: Vec<FfiSymbolRef>,
        diagnostics: Vec<FfiDiagnostic>,
    }

    #[derive(Clone, Debug)]
    struct FfiFileParseSummary {
        ok: bool,
        error_message: String,
        path: String,
        content_hash: u64,
        cache_hit: bool,
        preprocessor_hash: u64,
        includes: Vec<String>,
        unit_packages: Vec<String>,
        declared_modules: Vec<String>,
        declared_packages: Vec<String>,
        referenced_packages: Vec<String>,
        instantiated_modules: Vec<String>,
        module_stubs: Vec<FfiModuleStub>,
        module_spans: Vec<FfiSourceSpan>,
        diagnostics: Vec<FfiDiagnostic>,
    }

    #[derive(Clone, Debug)]
    struct FfiChildStubInput {
        module_name: String,
        stub_text: String,
        stub_text_hash: u64,
    }

    #[derive(Clone, Debug)]
    struct FfiSandboxElabRequest {
        target_module: String,
        target_file: String,
        package_files: Vec<String>,
        child_stubs: Vec<FfiChildStubInput>,
        param_overrides: Vec<FfiKeyValue>,
    }

    #[derive(Clone, Debug)]
    struct FfiSandboxElabResult {
        ok: bool,
        error_message: String,
        module_ir: FfiModuleIr,
    }

    #[derive(Clone, Debug)]
    struct FfiBridgeMetrics {
        syntax_tree_cache_hits: u64,
        syntax_tree_cache_misses: u64,
        stub_cache_hits: u64,
        stub_cache_misses: u64,
        sandbox_elaborations: u64,
    }

    unsafe extern "C++" {
        include!("bridge.hpp");

        type SlangSession;

        fn create_slang_session() -> UniquePtr<SlangSession>;

        fn upsert_file(
            self: Pin<&mut SlangSession>,
            path: &str,
            include_dirs: &[&str],
            content: &str,
            defines: &[&str],
        ) -> FfiFileParseSummary;

        fn seed_header(self: Pin<&mut SlangSession>, path: &str, content: &str) -> Result<()>;

        fn remove_file(self: Pin<&mut SlangSession>, path: &str) -> bool;

        fn elaborate_module_sandbox(
            self: Pin<&mut SlangSession>,
            req: &FfiSandboxElabRequest,
        ) -> FfiSandboxElabResult;

        fn metrics(self: &SlangSession) -> FfiBridgeMetrics;
    }
}
