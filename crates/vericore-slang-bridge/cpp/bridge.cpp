#include "vericore-slang-bridge/src/ffi.rs.h"

#include "bridge.hpp"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <memory>
#include <ranges>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include "slang/analysis/AnalysisManager.h"
#include "slang/analysis/AnalysisOptions.h"
#include "slang/ast/ASTVisitor.h"
#include "slang/ast/Compilation.h"
#include "slang/ast/Expression.h"
#include "slang/ast/Scope.h"
#include "slang/ast/Symbol.h"
#include "slang/ast/TimingControl.h"
#include "slang/ast/expressions/AssignmentExpressions.h"
#include "slang/ast/expressions/ConversionExpression.h"
#include "slang/ast/expressions/LiteralExpressions.h"
#include "slang/ast/expressions/MiscExpressions.h"
#include "slang/ast/expressions/OperatorExpressions.h"
#include "slang/ast/expressions/SelectExpressions.h"
#include "slang/ast/statements/ConditionalStatements.h"
#include "slang/ast/statements/LoopStatements.h"
#include "slang/ast/symbols/BlockSymbols.h"
#include "slang/ast/symbols/CompilationUnitSymbols.h"
#include "slang/ast/symbols/InstanceSymbols.h"
#include "slang/ast/symbols/MemberSymbols.h"
#include "slang/ast/symbols/ParameterSymbols.h"
#include "slang/ast/symbols/PortSymbols.h"
#include "slang/ast/symbols/SubroutineSymbols.h"
#include "slang/ast/symbols/VariableSymbols.h"
#include "slang/ast/types/AllTypes.h"
#include "slang/ast/types/Type.h"
#include "slang/diagnostics/DiagnosticClient.h"
#include "slang/diagnostics/DiagnosticEngine.h"
#include "slang/diagnostics/Diagnostics.h"
#include "slang/numeric/ConstantValue.h"
#include "slang/parsing/Preprocessor.h"
#include "slang/syntax/AllSyntax.h"
#include "slang/syntax/SyntaxKind.h"
#include "slang/syntax/SyntaxNode.h"
#include "slang/syntax/SyntaxTree.h"
#include "slang/syntax/SyntaxVisitor.h"
#include "slang/text/SourceLocation.h"
#include "slang/text/SourceManager.h"
#include "slang/util/Bag.h"

namespace vericore::bridge {

namespace {

constexpr uint64_t kFnvOffsetBasis = 0xcbf29ce484222325ULL;
constexpr uint64_t kFnvPrime = 0x0100000001b3ULL;
constexpr uint32_t kLintIlmSchemaVersion = 1;

class Fnv1a64 {
  public:
    void updateBytes(const void* data, size_t len) {
        const auto* bytes = static_cast<const uint8_t*>(data);
        for (size_t i = 0; i < len; ++i) {
            state_ ^= bytes[i];
            state_ *= kFnvPrime;
        }
    }

    void updateStr(std::string_view sv) {
        const uint64_t len = sv.size();
        updateU64(len);
        if (!sv.empty()) {
            updateBytes(sv.data(), sv.size());
        }
    }

    void updateU8(uint8_t v) { updateBytes(&v, sizeof(v)); }
    void updateBool(bool v) { updateU8(v ? 1U : 0U); }
    void updateU32(uint32_t v) { updateBytes(&v, sizeof(v)); }
    void updateU64(uint64_t v) { updateBytes(&v, sizeof(v)); }
    void updateI64(int64_t v) { updateBytes(&v, sizeof(v)); }

    [[nodiscard]] uint64_t finish() const { return state_; }

  private:
    uint64_t state_ = kFnvOffsetBasis;
};

uint64_t hashString(std::string_view sv) {
    Fnv1a64 h;
    if (!sv.empty()) {
        h.updateBytes(sv.data(), sv.size());
    }
    return h.finish();
}

uint64_t hashPreproc(rust::Slice<const rust::Str> includeDirs,
                     rust::Slice<const rust::Str> defines) {
    Fnv1a64 h;
    h.updateU64(includeDirs.size());
    for (const auto& dir : includeDirs) {
        h.updateStr(std::string_view(dir.data(), dir.size()));
    }
    h.updateU64(defines.size());
    for (const auto& def : defines) {
        h.updateStr(std::string_view(def.data(), def.size()));
    }
    return h.finish();
}

std::string toStdString(rust::Str s) { return {s.data(), s.size()}; }

std::string toStdString(const rust::String& s) { return {s.data(), s.size()}; }

std::string_view toSv(rust::Str s) { return {s.data(), s.size()}; }

std::string trimAscii(std::string_view sv) {
    size_t start = 0;
    while (start < sv.size() && std::isspace(static_cast<unsigned char>(sv[start])) != 0) {
        ++start;
    }
    size_t end = sv.size();
    while (end > start && std::isspace(static_cast<unsigned char>(sv[end - 1])) != 0) {
        --end;
    }
    return std::string(sv.substr(start, end - start));
}

// Resolve both ends before crossing the FFI. SourceManager owns the file
// names for the duration of the call, so a range needs only one owned path.
struct FilePosition {
    std::string_view file;
    uint32_t line = 1;
    uint32_t column = 1;
};

FilePosition filePosition(const slang::SourceManager& sm, slang::SourceLocation loc,
                          std::string_view fallbackFile) {
    if (!loc.valid()) {
        return {.file = fallbackFile};
    }
    const auto expanded = sm.getFullyExpandedLoc(loc);
    if (!expanded.valid() || !sm.isFileLoc(expanded)) {
        return {.file = fallbackFile};
    }
    const auto fname = sm.getFileName(expanded);
    return {.file = fname.empty() ? fallbackFile : fname,
            .line = std::max(1U, static_cast<uint32_t>(sm.getLineNumber(expanded))),
            .column = std::max(1U, static_cast<uint32_t>(sm.getColumnNumber(expanded)))};
}

FfiSourceSpan makeSpan(const slang::SourceManager& sm, slang::SourceLocation loc,
                       std::string_view fallbackFile = "") {
    const auto pos = filePosition(sm, loc, fallbackFile);
    FfiSourceSpan span;
    if (!pos.file.empty()) {
        span.file = rust::String(pos.file.data(), pos.file.size());
    }
    span.start_line = span.end_line = pos.line;
    span.start_col = span.end_col = pos.column;
    return span;
}

FfiSourceSpan makeRangeSpan(const slang::SourceManager& sm, slang::SourceRange range,
                            std::string_view fallbackFile = "") {
    if (!range.start().valid()) {
        return makeSpan(sm, range.end(), fallbackFile);
    }
    FfiSourceSpan startSpan = makeSpan(sm, range.start(), fallbackFile);
    if (!range.end().valid()) {
        return startSpan;
    }
    const auto endSpan = filePosition(sm, range.end(), fallbackFile);
    if (endSpan.file == toSv(startSpan.file) &&
        (endSpan.line > startSpan.start_line ||
         (endSpan.line == startSpan.start_line && endSpan.column >= startSpan.start_col))) {
        startSpan.end_line = endSpan.line;
        startSpan.end_col = endSpan.column;
    }
    return startSpan;
}

FfiPortDirection mapPortDirection(slang::ast::ArgumentDirection dir) {
    switch (dir) {
    case slang::ast::ArgumentDirection::In:
        return FfiPortDirection::Input;
    case slang::ast::ArgumentDirection::Out:
        return FfiPortDirection::Output;
    case slang::ast::ArgumentDirection::InOut:
        return FfiPortDirection::Inout;
    case slang::ast::ArgumentDirection::Ref:
        return FfiPortDirection::Ref;
    }
    return FfiPortDirection::Unknown;
}

uint8_t portDirectionTag(FfiPortDirection dir) {
    switch (dir) {
    case FfiPortDirection::Input:
        return 0;
    case FfiPortDirection::Output:
        return 1;
    case FfiPortDirection::Inout:
        return 2;
    case FfiPortDirection::Ref:
        return 3;
    case FfiPortDirection::Interface:
        return 4;
    case FfiPortDirection::Unknown:
        return 5;
    }
    return 5;
}

uint8_t logicKindTag(FfiLogicValueKind kind) {
    switch (kind) {
    case FfiLogicValueKind::TwoState:
        return 0;
    case FfiLogicValueKind::FourState:
        return 1;
    case FfiLogicValueKind::Unknown:
        return 2;
    }
    return 2;
}

uint8_t clkRstTag(FfiClkRstRole role) {
    switch (role) {
    case FfiClkRstRole::Clock:
        return 0;
    case FfiClkRstRole::AsyncResetActiveLow:
        return 1;
    case FfiClkRstRole::AsyncResetActiveHigh:
        return 2;
    case FfiClkRstRole::SyncReset:
        return 3;
    case FfiClkRstRole::Data:
        return 4;
    case FfiClkRstRole::Unknown:
        return 5;
    }
    return 5;
}

void computeLintIlmHashes(FfiLintIlm& ilm) {
    Fnv1a64 iface;
    iface.updateU32(ilm.schema_version);
    iface.updateStr(toStdString(ilm.module_name));
    iface.updateU64(ilm.param_hash);
    iface.updateU64(ilm.ports.size());
    for (const auto& port : ilm.ports) {
        iface.updateStr(toStdString(port.name));
        iface.updateU8(portDirectionTag(port.direction));
        iface.updateU32(port.width);
        iface.updateI64(port.msb);
        iface.updateI64(port.lsb);
        iface.updateBool(port.is_signed);
        iface.updateU8(logicKindTag(port.logic_kind));
        iface.updateStr(toStdString(port.type_text));
    }
    ilm.interface_hash = iface.finish();

    Fnv1a64 summary;
    summary.updateU64(ilm.interface_hash);
    summary.updateU64(ilm.feedthroughs.size());
    for (const auto& ft : ilm.feedthroughs) {
        summary.updateStr(toStdString(ft.in_port));
        summary.updateU32(ft.in_msb);
        summary.updateU32(ft.in_lsb);
        summary.updateStr(toStdString(ft.out_port));
        summary.updateU32(ft.out_msb);
        summary.updateU32(ft.out_lsb);
    }
    summary.updateU64(ilm.clock_reset_roles.size());
    for (const auto& role : ilm.clock_reset_roles) {
        summary.updateStr(toStdString(role.port_name));
        summary.updateU8(clkRstTag(role.role));
    }
    summary.updateU64(ilm.const_outputs.size());
    for (const auto& c : ilm.const_outputs) {
        summary.updateStr(toStdString(c.port_name));
        summary.updateU32(c.msb);
        summary.updateU32(c.lsb);
        summary.updateStr(toStdString(c.const_value));
    }
    summary.updateU64(ilm.internal_bbox_refs.size());
    for (const auto& bbox : ilm.internal_bbox_refs) {
        summary.updateStr(toStdString(bbox));
    }
    ilm.summary_hash = summary.finish();
}

uint64_t computeSymbolId(std::string_view moduleName, FfiSymbolKind kind, std::string_view name,
                         const FfiSourceSpan& span, uint32_t occurrence = 0) {
    Fnv1a64 h;
    h.updateStr(moduleName);
    h.updateU32(static_cast<uint32_t>(kind));
    h.updateStr(name);
    h.updateStr(toStdString(span.file));
    // Absolute source coordinates move when an unrelated declaration grows.
    // Disambiguate repeated names (e.g. generated scopes) in traversal order.
    h.updateU32(occurrence);
    return h.finish();
}

class CollectingDiagnosticClient final : public slang::DiagnosticClient {
  public:
    CollectingDiagnosticClient(std::vector<FfiDiagnostic>* out, const slang::SourceManager* sm,
                               std::string fallbackFile)
        : out_(out), sm_(sm), fallbackFile_(std::move(fallbackFile)) {}

    void report(const slang::ReportedDiagnostic& diag) override {
        if (diag.severity == slang::DiagnosticSeverity::Ignored) {
            return;
        }
        FfiDiagnostic item;
        const std::string_view codeSv = slang::toString(diag.originalDiagnostic.code);
        item.code = rust::String(std::string(codeSv));

        switch (diag.severity) {
        case slang::DiagnosticSeverity::Error:
        case slang::DiagnosticSeverity::Fatal:
            item.severity = FfiDiagSeverity::Error;
            break;
        case slang::DiagnosticSeverity::Warning:
            item.severity = FfiDiagSeverity::Warning;
            break;
        case slang::DiagnosticSeverity::Note:
            item.severity = FfiDiagSeverity::Info;
            break;
        case slang::DiagnosticSeverity::Ignored:
            return;
        }

        item.message = rust::String(diag.formattedMessage);
        if (!diag.ranges.empty()) {
            item.span = makeRangeSpan(*sm_, diag.ranges.front(), fallbackFile_);
        } else {
            item.span = makeSpan(*sm_, diag.location, fallbackFile_);
        }

        // Suppress diagnostics emitted inside synthesized empty-body child stubs.
        const std::string_view fileSv(item.span.file.data(), item.span.file.size());
        if (fileSv.starts_with("<stub>/")) {
            return;
        }

        if (diag.originalDiagnostic.symbol != nullptr) {
            item.has_hier_path = true;
            item.hier_path = rust::String(diag.originalDiagnostic.symbol->getHierarchicalPath());
        } else {
            item.has_hier_path = false;
        }
        item.source = rust::String("slang");
        out_->push_back(std::move(item));
    }

  private:
    std::vector<FfiDiagnostic>* out_;
    const slang::SourceManager* sm_;
    std::string fallbackFile_;
};

void collectDiagnostics(const slang::SourceManager& sm, const slang::Diagnostics& diags,
                        std::string_view fallbackFile, rust::Vec<FfiDiagnostic>& out) {
    if (diags.empty()) {
        return;
    }
    std::vector<FfiDiagnostic> collected;
    collected.reserve(diags.size());

    slang::DiagnosticEngine engine(sm);
    static const std::vector<std::string> kLintWarnOpts = {
        "default",
        "extra",
        "conversion",
        "unused",
        "unconnected-port",
        "empty-connection",
        "shadow",
        "parentheses",
        "sign-compare",
        "arith-op-mismatch",
        "bitwise-op-mismatch",
        "comparison-mismatch",
        "implicit-net",
        "case-not-wildcard",
        "casez-with-x",
        "unnamed-generate",
        "signed-logical-shift",
        "no-unused-def",
        "no-unused-package-var",
        "no-unused-package-typedef",
        "no-unused-package-parameter",
        "no-unused-package-type-parameter",
        "no-unused-package-subroutine",
        "no-unused-package-assertion-decl",
        "no-unused-wildcard-import",
        "no-unused-import",
    };
    (void)engine.setWarningOptions(kLintWarnOpts);
    auto client =
        std::make_shared<CollectingDiagnosticClient>(&collected, &sm, std::string(fallbackFile));
    engine.addClient(client);
    engine.issue(diags);

    for (auto& d : collected) {
        out.push_back(std::move(d));
    }
}

void pushUnique(rust::Vec<rust::String>& vec, std::unordered_set<std::string>& seen,
                std::string_view val) {
    if (val.empty()) {
        return;
    }
    std::string str(val);
    if (seen.insert(str).second) {
        vec.push_back(rust::String(str));
    }
}

class StubHeaderExtractor final : public slang::syntax::SyntaxVisitor<StubHeaderExtractor> {
  public:
    explicit StubHeaderExtractor(const slang::SourceManager* sm, std::string_view filePath,
                                 const std::vector<std::string>* unitImports,
                                 FfiFileParseSummary* summary)
        : sm_(sm), filePath_(filePath), unitImports_(unitImports), summary_(summary) {}

    void handle(const slang::syntax::PackageImportDeclarationSyntax& node) {
        for (const auto* item : node.items) {
            if (item != nullptr && !item->package.isMissing()) {
                recordPackage(item->package.valueText());
            }
        }
    }

    void handle(const slang::syntax::ScopedNameSyntax& node) {
        if (node.left != nullptr && node.left->kind == slang::syntax::SyntaxKind::IdentifierName) {
            const auto& id = node.left->as<slang::syntax::IdentifierNameSyntax>();
            if (!id.identifier.isMissing()) {
                const std::string_view pkg = id.identifier.valueText();
                if (pkg != "std") {
                    recordPackage(pkg);
                }
            }
        }
        visitDefault(node);
    }

    void handle(const slang::syntax::ModuleDeclarationSyntax& node) {
        if (node.header == nullptr) {
            return;
        }
        const auto kind = node.kind;
        if (kind == slang::syntax::SyntaxKind::PackageDeclaration) {
            if (!node.header->name.isMissing()) {
                pushUnique(summary_->declared_packages, seenDeclPkgs_,
                           node.header->name.valueText());
            }
            visitDefault(node);
            return;
        }

        if (kind != slang::syntax::SyntaxKind::ModuleDeclaration) {
            visitDefault(node);
            return;
        }

        const std::string_view modNameSv =
            node.header->name.isMissing() ? "" : node.header->name.valueText();
        if (!modNameSv.empty()) {
            pushUnique(summary_->declared_modules, seenDeclMods_, modNameSv);

            FfiModuleStub stub;
            stub.module_name = rust::String(std::string(modNameSv));

            summary_->module_spans.push_back(makeRangeSpan(*sm_, node.sourceRange(), filePath_));
            extractStubParamsAndPorts(node, stub);
            buildRawHeaderSv(node, stub);
            auto* previous = currentStub_;
            currentStub_ = &stub;
            const size_t index = summary_->module_stubs.size();
            summary_->module_stubs.push_back(FfiModuleStub{});
            visitDefault(node);
            currentStub_ = previous;
            summary_->module_stubs[index] = std::move(stub);
            return;
        }

        visitDefault(node);
    }

    void handle(const slang::syntax::HierarchyInstantiationSyntax& node) {
        if (!node.type.isMissing()) {
            pushUnique(summary_->instantiated_modules, seenInstMods_, node.type.valueText());
            if (currentStub_ != nullptr) {
                currentStub_->children.push_back(rust::String(std::string(node.type.valueText())));
            }
        }
        visitDefault(node);
    }

  private:
    void recordPackage(std::string_view name) {
        pushUnique(summary_->referenced_packages, seenRefPkgs_, name);
        auto& packages = currentStub_ ? currentStub_->packages : summary_->unit_packages;
        if (std::ranges::none_of(packages, [name](const auto& p) {
                return std::string_view(p.data(), p.size()) == name;
            })) {
            packages.push_back(rust::String(std::string(name)));
        }
    }

    void extractStubParamsAndPorts(const slang::syntax::ModuleDeclarationSyntax& node,
                                   FfiModuleStub& stub) {
        if (node.header != nullptr && node.header->parameters != nullptr) {
            auto paramVisitor = slang::syntax::makeSyntaxVisitor(
                [&](auto& v, const slang::syntax::ParameterDeclarationSyntax& p) {
                    const std::string typeText =
                        p.type != nullptr ? trimAscii(p.type->toString()) : "";
                    for (const auto* decl : p.declarators) {
                        if (decl == nullptr || decl->name.isMissing()) {
                            continue;
                        }
                        FfiParamDecl pd;
                        pd.name = rust::String(std::string(decl->name.valueText()));
                        pd.type_text = rust::String(typeText);
                        if (decl->initializer != nullptr && decl->initializer->expr != nullptr) {
                            pd.default_expr =
                                rust::String(trimAscii(decl->initializer->expr->toString()));
                        }
                        stub.parameters.push_back(std::move(pd));
                    }
                    v.visitDefault(p);
                },
                [&](auto& v, const slang::syntax::TypeParameterDeclarationSyntax& tp) {
                    for (const auto* decl : tp.declarators) {
                        if (decl == nullptr || decl->name.isMissing()) {
                            continue;
                        }
                        FfiParamDecl pd;
                        pd.name = rust::String(std::string(decl->name.valueText()));
                        pd.type_text = rust::String("type");
                        if (decl->assignment != nullptr && decl->assignment->type != nullptr) {
                            pd.default_expr =
                                rust::String(trimAscii(decl->assignment->type->toString()));
                        }
                        stub.parameters.push_back(std::move(pd));
                    }
                    v.visitDefault(tp);
                });
            node.header->parameters->visit(paramVisitor);
        }

        if (node.header != nullptr && node.header->ports != nullptr) {
            auto portVisitor = slang::syntax::makeSyntaxVisitor(
                [&](auto& v, const slang::syntax::ImplicitAnsiPortSyntax& ap) {
                    if (ap.declarator != nullptr && !ap.declarator->name.isMissing()) {
                        FfiPortSummary ps;
                        ps.name = rust::String(std::string(ap.declarator->name.valueText()));
                        ps.direction = FfiPortDirection::Unknown;
                        ps.width = 1;
                        ps.msb = 0;
                        ps.lsb = 0;
                        ps.is_signed = false;
                        ps.logic_kind = FfiLogicValueKind::FourState;
                        if (ap.header != nullptr) {
                            ps.type_text = rust::String(trimAscii(ap.header->toString()));
                            if (ap.header->kind == slang::syntax::SyntaxKind::InterfacePortHeader) {
                                ps.direction = FfiPortDirection::Interface;
                                ps.logic_kind = FfiLogicValueKind::Unknown;
                            } else if (ap.header->kind ==
                                       slang::syntax::SyntaxKind::VariablePortHeader) {
                                const auto& vh =
                                    ap.header->as<slang::syntax::VariablePortHeaderSyntax>();
                                ps.direction = directionFromKeyword(vh.direction.kind);
                            } else if (ap.header->kind ==
                                       slang::syntax::SyntaxKind::NetPortHeader) {
                                const auto& nh =
                                    ap.header->as<slang::syntax::NetPortHeaderSyntax>();
                                ps.direction = directionFromKeyword(nh.direction.kind);
                            }
                        }
                        ps.span = makeRangeSpan(*sm_, ap.sourceRange(), filePath_);
                        stub.ports.push_back(std::move(ps));
                    }
                    v.visitDefault(ap);
                },
                [&](auto& v, const slang::syntax::ExplicitAnsiPortSyntax& ep) {
                    if (!ep.name.isMissing()) {
                        FfiPortSummary ps;
                        ps.name = rust::String(std::string(ep.name.valueText()));
                        ps.direction = FfiPortDirection::Unknown;
                        ps.width = 1;
                        ps.msb = 0;
                        ps.lsb = 0;
                        ps.is_signed = false;
                        ps.logic_kind = FfiLogicValueKind::FourState;
                        ps.span = makeRangeSpan(*sm_, ep.sourceRange(), filePath_);
                        stub.ports.push_back(std::move(ps));
                    }
                    v.visitDefault(ep);
                });
            node.header->ports->visit(portVisitor);
        }
    }

    static FfiPortDirection directionFromKeyword(slang::parsing::TokenKind kind) {
        switch (kind) {
        case slang::parsing::TokenKind::InputKeyword:
            return FfiPortDirection::Input;
        case slang::parsing::TokenKind::OutputKeyword:
            return FfiPortDirection::Output;
        case slang::parsing::TokenKind::InOutKeyword:
            return FfiPortDirection::Inout;
        case slang::parsing::TokenKind::RefKeyword:
            return FfiPortDirection::Ref;
        default:
            return FfiPortDirection::Unknown;
        }
    }

    void buildRawHeaderSv(const slang::syntax::ModuleDeclarationSyntax& node, FfiModuleStub& stub) {
        if (node.header == nullptr) {
            stub.has_raw_header_sv = false;
            return;
        }

        std::string raw;
        for (const auto& imp : *unitImports_) {
            raw.append(imp);
            raw.push_back('\n');
        }

        raw.append(trimAscii(node.header->toString()));

        // Ensure non-ANSI modules include port/local parameter declarations needed to compile stub.
        const bool isNonAnsi =
            node.header->ports != nullptr &&
            node.header->ports->kind == slang::syntax::SyntaxKind::NonAnsiPortList;
        if (isNonAnsi) {
            for (const auto* member : node.members) {
                if (member == nullptr) {
                    continue;
                }
                if (member->kind == slang::syntax::SyntaxKind::PortDeclaration ||
                    member->kind == slang::syntax::SyntaxKind::ParameterDeclarationStatement) {
                    raw.push_back('\n');
                    raw.append(trimAscii(member->toString()));
                }
            }
        }

        // Also preserve any body-level package imports if header imports didn't already cover them.
        for (const auto* member : node.members) {
            if (member != nullptr &&
                member->kind == slang::syntax::SyntaxKind::PackageImportDeclaration) {
                raw.push_back('\n');
                raw.append(trimAscii(member->toString()));
            }
        }

        raw.append("\nendmodule\n");
        stub.has_raw_header_sv = true;
        stub.raw_header_sv = rust::String(raw);
    }

    const slang::SourceManager* sm_;
    std::string_view filePath_;
    const std::vector<std::string>* unitImports_;
    FfiFileParseSummary* summary_;
    FfiModuleStub* currentStub_ = nullptr;

    std::unordered_set<std::string> seenDeclMods_;
    std::unordered_set<std::string> seenDeclPkgs_;
    std::unordered_set<std::string> seenRefPkgs_;
    std::unordered_set<std::string> seenInstMods_;
};

std::vector<std::string> collectUnitImports(const slang::syntax::SyntaxNode& root) {
    std::vector<std::string> imports;
    std::unordered_set<std::string> seen;
    if (root.kind != slang::syntax::SyntaxKind::CompilationUnit) {
        return imports;
    }
    for (uint32_t i = 0; i < root.getChildCount(); ++i) {
        const auto* child = root.childNode(i);
        if (child != nullptr &&
            child->kind == slang::syntax::SyntaxKind::PackageImportDeclaration) {
            std::string text = trimAscii(child->toString());
            if (!text.empty() && seen.insert(text).second) {
                imports.push_back(std::move(text));
            }
        }
    }
    return imports;
}

const slang::ast::ValueSymbol* unwrapValueSymbol(const slang::ast::Expression* expr) {
    while (expr != nullptr && !expr->bad()) {
        if (expr->kind == slang::ast::ExpressionKind::NamedValue ||
            expr->kind == slang::ast::ExpressionKind::HierarchicalValue) {
            return &expr->as<slang::ast::ValueExpressionBase>().symbol;
        }
        if (expr->kind == slang::ast::ExpressionKind::Conversion) {
            expr = &expr->as<slang::ast::ConversionExpression>().operand();
            continue;
        }
        if (expr->kind == slang::ast::ExpressionKind::ElementSelect) {
            expr = &expr->as<slang::ast::ElementSelectExpression>().value();
            continue;
        }
        if (expr->kind == slang::ast::ExpressionKind::RangeSelect) {
            expr = &expr->as<slang::ast::RangeSelectExpression>().value();
            continue;
        }
        if (expr->kind == slang::ast::ExpressionKind::MemberAccess) {
            expr = &expr->as<slang::ast::MemberAccessExpression>().value();
            continue;
        }
        if (expr->kind == slang::ast::ExpressionKind::Assignment) {
            expr = &expr->as<slang::ast::AssignmentExpression>().left();
            continue;
        }
        break;
    }
    return nullptr;
}

std::pair<uint32_t, uint32_t> extractBitSlice(const slang::ast::Expression* expr,
                                              uint32_t fallbackWidth) {
    uint32_t msb = fallbackWidth > 0 ? fallbackWidth - 1 : 0;
    uint32_t lsb = 0;
    if (expr == nullptr || expr->bad()) {
        return {msb, lsb};
    }

    if (expr->kind == slang::ast::ExpressionKind::RangeSelect) {
        const auto& rs = expr->as<slang::ast::RangeSelectExpression>();
        const auto* leftConst = rs.left().getConstant();
        const auto* rightConst = rs.right().getConstant();
        if (leftConst != nullptr && leftConst->isInteger() && rightConst != nullptr &&
            rightConst->isInteger()) {
            const auto l = leftConst->integer().as<int64_t>();
            const auto r = rightConst->integer().as<int64_t>();
            if (l.has_value() && r.has_value() && *l >= 0 && *r >= 0) {
                msb = static_cast<uint32_t>(std::max(*l, *r));
                lsb = static_cast<uint32_t>(std::min(*l, *r));
            }
        }
    } else if (expr->kind == slang::ast::ExpressionKind::ElementSelect) {
        const auto& es = expr->as<slang::ast::ElementSelectExpression>();
        const auto* selConst = es.selector().getConstant();
        if (selConst != nullptr && selConst->isInteger()) {
            const auto idx = selConst->integer().as<int64_t>();
            if (idx.has_value() && *idx >= 0) {
                msb = static_cast<uint32_t>(*idx);
                lsb = static_cast<uint32_t>(*idx);
            }
        }
    }
    return {msb, lsb};
}

struct ExtractedTypeInfo {
    uint32_t width = 0;
    int64_t msb = 0;
    int64_t lsb = 0;
    bool isSigned = false;
    FfiLogicValueKind logicKind = FfiLogicValueKind::Unknown;
    std::string typeText;
};

// A read only needs the bit width. Formatting the whole type for every
// reference can dominate extraction in large expressions.
uint32_t bitWidth(const slang::ast::Type& ty) {
    if (ty.isError()) {
        return 0;
    }
    const auto bw = ty.getBitWidth();
    if (bw == 0 && ty.isFixedSize()) {
        return static_cast<uint32_t>(std::min<uint64_t>(ty.getBitstreamWidth(), UINT32_MAX));
    }
    return static_cast<uint32_t>(bw);
}

ExtractedTypeInfo extractTypeInfo(const slang::ast::Type& ty) {
    ExtractedTypeInfo info;
    if (ty.isError()) {
        return info;
    }
    info.width = bitWidth(ty);

    if (ty.hasFixedRange()) {
        const auto range = ty.getFixedRange();
        info.msb = range.left;
        info.lsb = range.right;
    } else {
        info.msb = info.width > 0 ? static_cast<int64_t>(info.width) - 1 : 0;
        info.lsb = 0;
    }
    info.isSigned = ty.isSigned();
    info.logicKind = ty.isFourState() ? FfiLogicValueKind::FourState : FfiLogicValueKind::TwoState;
    info.typeText = ty.toString();
    return info;
}

std::pair<uint32_t, uint32_t> extractResolvedSlice(const slang::ast::Expression* expr,
                                                   const slang::ast::Type& symType,
                                                   uint32_t fallbackWidth) {
    if (expr == nullptr || expr->bad()) {
        return {fallbackWidth > 0 ? fallbackWidth - 1 : 0, 0};
    }
    if (symType.isUnpackedArray()) {
        const auto* elemTy = symType.getArrayElementType();
        const uint32_t elemW = elemTy != nullptr ? std::max<uint32_t>(1U, bitWidth(*elemTy)) : 1U;
        uint32_t localMsb = elemW > 0 ? elemW - 1 : 0;
        uint32_t localLsb = 0;
        const slang::ast::Expression* inner = expr;

        if (inner->kind == slang::ast::ExpressionKind::ElementSelect) {
            const auto& outerEs = inner->as<slang::ast::ElementSelectExpression>();
            if (!outerEs.value().type->isUnpackedArray()) {
                std::tie(localMsb, localLsb) = extractBitSlice(inner, elemW);
                inner = &outerEs.value();
            }
        } else if (inner->kind == slang::ast::ExpressionKind::RangeSelect) {
            const auto& outerRs = inner->as<slang::ast::RangeSelectExpression>();
            if (!outerRs.value().type->isUnpackedArray()) {
                std::tie(localMsb, localLsb) = extractBitSlice(inner, elemW);
                inner = &outerRs.value();
            }
        }

        if (inner->kind == slang::ast::ExpressionKind::ElementSelect) {
            const auto& arrEs = inner->as<slang::ast::ElementSelectExpression>();
            const auto* selConst = arrEs.selector().getConstant();
            if (selConst != nullptr && selConst->isInteger()) {
                const auto idx = selConst->integer().as<int64_t>();
                if (idx.has_value() && *idx >= 0) {
                    const uint64_t base = static_cast<uint64_t>(*idx) * elemW;
                    const uint64_t hi = base + localMsb;
                    const uint64_t lo = base + localLsb;
                    if (hi < (UINT32_MAX / 2U)) {
                        return {static_cast<uint32_t>(hi), static_cast<uint32_t>(lo)};
                    }
                }
            }
        }
        return {fallbackWidth > 0 ? fallbackWidth - 1 : 0, 0};
    }
    return extractBitSlice(expr, fallbackWidth);
}

struct ConcatSlice {
    const slang::ast::Expression* expr = nullptr;
    uint32_t width = 1;
    uint32_t lsb = 0;
    uint32_t msb = 0;
};

void collectConcatLeaves(const slang::ast::Expression& expr,
                         std::vector<const slang::ast::Expression*>& leaves) {
    if (expr.bad()) {
        return;
    }
    const slang::ast::Expression* cur = &expr;
    while (cur->kind == slang::ast::ExpressionKind::Conversion &&
           cur->as<slang::ast::ConversionExpression>().operand().kind ==
               slang::ast::ExpressionKind::Concatenation) {
        cur = &cur->as<slang::ast::ConversionExpression>().operand();
    }
    if (cur->kind == slang::ast::ExpressionKind::Concatenation) {
        const auto& concat = cur->as<slang::ast::ConcatenationExpression>();
        for (const auto* op : concat.operands()) {
            if (op != nullptr && !op->bad()) {
                collectConcatLeaves(*op, leaves);
            }
        }
        return;
    }
    leaves.push_back(cur);
}

std::vector<ConcatSlice> buildConcatSlices(const slang::ast::Expression& expr) {
    std::vector<const slang::ast::Expression*> leaves;
    collectConcatLeaves(expr, leaves);

    std::vector<ConcatSlice> slices(leaves.size());
    uint64_t bitOffset = 0;
    for (size_t rev = leaves.size(); rev > 0; --rev) {
        const size_t idx = rev - 1;
        const auto* leaf = leaves[idx];
        const uint32_t w = std::max<uint32_t>(1U, bitWidth(*leaf->type));
        slices[idx] = ConcatSlice{
            .expr = leaf,
            .width = w,
            .lsb = static_cast<uint32_t>(std::min<uint64_t>(bitOffset, UINT32_MAX / 2U)),
            .msb = static_cast<uint32_t>(std::min<uint64_t>(bitOffset + w - 1U, UINT32_MAX / 2U)),
        };
        bitOffset += w;
    }
    return slices;
}

struct RhsReadContext {
    const slang::SourceManager* sm = nullptr;
    std::string_view consumer;
    std::string_view fallbackFile;
    const std::unordered_map<std::string, uint64_t>* symbolIds = nullptr;
    rust::Vec<FfiBitLoadEdge>* loads = nullptr;
    rust::Vec<FfiSymbolRef>* refs = nullptr;
};

void recordValueRead(const slang::ast::ValueSymbol& sym, uint32_t msb, uint32_t lsb,
                     slang::SourceRange range, const RhsReadContext& ctx,
                     std::vector<std::tuple<std::string, uint32_t, uint32_t>>& readSignals) {
    const std::string name(sym.name);
    if (name.empty()) {
        return;
    }
    auto span = makeRangeSpan(*ctx.sm, range, ctx.fallbackFile);

    FfiBitLoadEdge load;
    load.source_net = rust::String(name);
    load.msb = msb;
    load.lsb = lsb;
    load.consumer = rust::String(ctx.consumer.data(), ctx.consumer.size());
    load.span = span;
    ctx.loads->push_back(std::move(load));

    FfiSymbolRef ref;
    ref.target_name = rust::String(name);
    auto it = ctx.symbolIds->find(name);
    if (it != ctx.symbolIds->end()) {
        ref.has_target_symbol_id = true;
        ref.target_symbol_id = it->second;
    } else {
        ref.has_target_symbol_id = false;
        ref.target_symbol_id = 0;
    }
    ref.context = FfiRefContext::Read;
    ref.span = std::move(span);
    ctx.refs->push_back(std::move(ref));

    readSignals.emplace_back(name, msb, lsb);
}

struct BitSliceRange {
    uint32_t lo = 0;
    uint32_t hi = 0;
};

bool tryRecordDirectSubSliceRead(
    const slang::ast::Expression* expr, BitSliceRange slice, const RhsReadContext& ctx,
    std::vector<std::tuple<std::string, uint32_t, uint32_t>>& readSignals) {
    const slang::ast::Expression* cur = expr;
    while (cur != nullptr && cur->kind == slang::ast::ExpressionKind::Conversion) {
        cur = &cur->as<slang::ast::ConversionExpression>().operand();
    }
    if (cur == nullptr || cur->bad()) {
        return false;
    }
    if (cur->kind == slang::ast::ExpressionKind::NamedValue) {
        const auto& nve = cur->as<slang::ast::NamedValueExpression>();
        const auto& ty = nve.symbol.getType();
        if (!ty.isError() && ty.isIntegral()) {
            const auto ti = extractTypeInfo(ty);
            const uint32_t w = std::max<uint32_t>(1U, ti.width);
            const uint32_t baseLo = (ti.msb >= 0 && ti.lsb >= 0)
                                        ? static_cast<uint32_t>(std::min<int64_t>(ti.msb, ti.lsb))
                                        : 0U;
            const uint32_t maxBit = baseLo + (w > 0 ? w - 1U : 0U);
            const uint32_t subLo = baseLo + slice.lo;
            const uint32_t subHi = baseLo + slice.hi;
            if (subLo <= maxBit) {
                recordValueRead(nve.symbol, std::min(maxBit, subHi), subLo, cur->sourceRange, ctx,
                                readSignals);
            } else if (ty.isSigned()) {
                recordValueRead(nve.symbol, maxBit, maxBit, cur->sourceRange, ctx, readSignals);
            }
            return true;
        }
    } else if (cur->kind == slang::ast::ExpressionKind::RangeSelect) {
        const auto& rs = cur->as<slang::ast::RangeSelectExpression>();
        if (rs.value().kind == slang::ast::ExpressionKind::NamedValue) {
            const auto& nve = rs.value().as<slang::ast::NamedValueExpression>();
            const auto& ty = nve.symbol.getType();
            if (!ty.isError() && ty.isIntegral()) {
                const uint32_t w = std::max<uint32_t>(1U, bitWidth(ty));
                const auto [baseMsb, baseLsb] = extractBitSlice(cur, w);
                const uint32_t subLo = baseLsb + slice.lo;
                const uint32_t subHi = std::min(baseMsb, baseLsb + slice.hi);
                if (subLo <= baseMsb) {
                    recordValueRead(nve.symbol, subHi, subLo, cur->sourceRange, ctx, readSignals);
                } else if (ty.isSigned()) {
                    recordValueRead(nve.symbol, baseMsb, baseMsb, cur->sourceRange, ctx,
                                    readSignals);
                }
                return true;
            }
        }
    }
    return false;
}

bool isPureInferredLatch(const slang::ast::Statement& stmt) {
    const slang::ast::Statement* cur = &stmt;
    while (cur != nullptr && !cur->bad()) {
        if (cur->kind == slang::ast::StatementKind::Block) {
            cur = &cur->as<slang::ast::BlockStatement>().body;
        } else if (cur->kind == slang::ast::StatementKind::List) {
            const auto& list = cur->as<slang::ast::StatementList>().list;
            if (list.size() == 1 && list[0] != nullptr) {
                cur = list[0];
            } else {
                break;
            }
        } else {
            break;
        }
    }
    if (cur == nullptr || cur->bad() || cur->kind != slang::ast::StatementKind::Conditional) {
        return false;
    }
    const auto& cond = cur->as<slang::ast::ConditionalStatement>();
    if (cond.ifFalse != nullptr) {
        return false;
    }
    size_t assignCount = 0;
    bool hasSelfRef = false;
    auto checker = slang::ast::makeVisitor([&](auto& /*v*/,
                                               const slang::ast::AssignmentExpression& assign) {
        if (assign.bad()) {
            return;
        }
        ++assignCount;
        std::unordered_set<std::string> lhsNames;
        std::vector<const slang::ast::Expression*> lhsLeaves;
        collectConcatLeaves(assign.left(), lhsLeaves);
        for (const auto* leaf : lhsLeaves) {
            if (const auto* sym = unwrapValueSymbol(leaf); sym != nullptr && !sym->name.empty()) {
                lhsNames.emplace(sym->name);
            }
        }
        auto rhsChecker =
            slang::ast::makeVisitor([&](auto& rv, const slang::ast::NamedValueExpression& nve) {
                if (!nve.bad() && lhsNames.contains(std::string(nve.symbol.name))) {
                    hasSelfRef = true;
                }
                rv.visitDefault(nve);
            });
        assign.right().visit(rhsChecker);
    });
    cond.ifTrue.visit(checker);
    return assignCount > 0 && !hasSelfRef;
}

bool isSequentialProcedure(const slang::ast::ProceduralBlockSymbol& proc) {
    if (proc.procedureKind == slang::ast::ProceduralBlockKind::AlwaysFF ||
        proc.procedureKind == slang::ast::ProceduralBlockKind::AlwaysLatch) {
        return true;
    }
    if (proc.procedureKind != slang::ast::ProceduralBlockKind::Always) {
        return false;
    }
    const auto& body = proc.getBody();
    if (body.bad() || body.kind != slang::ast::StatementKind::Timed) {
        return true;
    }
    const auto& timed = body.as<slang::ast::TimedStatement>();
    const auto& timing = timed.timing;
    if (timing.kind == slang::ast::TimingControlKind::ImplicitEvent) {
        return isPureInferredLatch(timed.stmt);
    }
    if (timing.kind == slang::ast::TimingControlKind::SignalEvent) {
        if (timing.as<slang::ast::SignalEventControl>().edge != slang::ast::EdgeKind::None) {
            return true;
        }
        return isPureInferredLatch(timed.stmt);
    }
    if (timing.kind == slang::ast::TimingControlKind::EventList) {
        const auto& list = timing.as<slang::ast::EventListControl>();
        for (const auto* ev : list.events) {
            if (ev != nullptr && ev->kind == slang::ast::TimingControlKind::SignalEvent &&
                ev->as<slang::ast::SignalEventControl>().edge != slang::ast::EdgeKind::None) {
                return true;
            }
        }
        return isPureInferredLatch(timed.stmt);
    }
    return true;
}

std::vector<std::tuple<std::string, uint32_t, uint32_t>>
collectRhsReads(const slang::ast::Expression& expr, const RhsReadContext& ctx) {
    std::vector<std::tuple<std::string, uint32_t, uint32_t>> readSignals;
    auto visitor = slang::ast::makeVisitor(
        [&](auto& v, const slang::ast::ElementSelectExpression& es) {
            if (es.bad()) {
                return;
            }
            if (es.value().kind == slang::ast::ExpressionKind::NamedValue) {
                const auto& nve = es.value().as<slang::ast::NamedValueExpression>();
                const auto& ty = nve.symbol.getType();
                if (!ty.isError() && (ty.isIntegral() || ty.isUnpackedArray())) {
                    const uint32_t w = std::max<uint32_t>(1U, bitWidth(ty));
                    const auto [msb, lsb] = extractResolvedSlice(&es, ty, w);
                    recordValueRead(nve.symbol, msb, lsb, es.sourceRange, ctx, readSignals);
                    es.selector().visit(v);
                    return;
                }
            }
            v.visitDefault(es);
        },
        [&](auto& v, const slang::ast::RangeSelectExpression& rs) {
            if (rs.bad()) {
                return;
            }
            if (rs.value().kind == slang::ast::ExpressionKind::NamedValue) {
                const auto& nve = rs.value().as<slang::ast::NamedValueExpression>();
                const auto& ty = nve.symbol.getType();
                if (!ty.isError() && ty.isIntegral()) {
                    const uint32_t w =
                        static_cast<uint32_t>(std::max<uint64_t>(1U, ty.getBitWidth()));
                    const auto [msb, lsb] = extractBitSlice(&rs, w);
                    recordValueRead(nve.symbol, msb, lsb, rs.sourceRange, ctx, readSignals);
                    rs.left().visit(v);
                    rs.right().visit(v);
                    return;
                }
            }
            v.visitDefault(rs);
        },
        [&](auto& v, const slang::ast::NamedValueExpression& nve) {
            if (nve.bad()) {
                return;
            }
            const auto& ty = nve.symbol.getType();
            const uint32_t w = std::max<uint32_t>(1U, bitWidth(ty));
            const uint32_t msb = w > 0 ? w - 1 : 0;
            recordValueRead(nve.symbol, msb, 0, nve.sourceRange, ctx, readSignals);
            v.visitDefault(nve);
        });
    expr.visit(visitor);
    return readSignals;
}

class TopModuleExtractor final
    : public slang::ast::ASTVisitor<TopModuleExtractor, slang::ast::VisitFlags::AllGood> {
  public:
    TopModuleExtractor(const slang::ast::InstanceSymbol* topInst, const slang::SourceManager* sm,
                       std::string_view targetFile, FfiModuleIr* out)
        : topInst_(topInst), sm_(sm), targetFile_(targetFile), out_(out),
          moduleName_(topInst->getDefinition().name) {
        out_->module_name = rust::String(moduleName_);
        out_->source_file = rust::String(std::string(targetFile_));
        out_->span = makeSpan(*sm_, topInst_->getDefinition().location, targetFile_);
        out_->ilm.schema_version = kLintIlmSchemaVersion;
        out_->ilm.module_name = out_->module_name;

        FfiSymbolDef modSym;
        modSym.name = out_->module_name;
        modSym.kind = FfiSymbolKind::Module;
        modSym.type_text = rust::String("module");
        modSym.resolved_width = 0;
        modSym.span = out_->span;
        modSym.id = computeSymbolId(moduleName_, modSym.kind, moduleName_, modSym.span);
        out_->symbols.push_back(std::move(modSym));

        extractPorts();
    }

    void handle(const slang::ast::GenerateBlockSymbol& block) {
        if (block.isUninstantiated) {
            return;
        }
        visitDefault(block);
    }

    void handle(const slang::ast::InstanceSymbol& inst) {
        if (&inst == topInst_) {
            visitDefault(inst);
            return;
        }

        // Stop at child module boundary: never descend into stubbed child bodies.
        FfiChildInstance child;
        child.instance_name = rust::String(std::string(inst.name));
        child.module_name = rust::String(std::string(inst.getDefinition().name));
        child.span = makeSpan(*sm_, inst.location, targetFile_);

        for (const auto* paramBase : inst.body.getParameters()) {
            if (paramBase == nullptr || !paramBase->isPortParam()) {
                continue;
            }
            if (paramBase->symbol.kind == slang::ast::SymbolKind::Parameter) {
                const auto& p = paramBase->symbol.as<slang::ast::ParameterSymbol>();
                if (p.isOverridden()) {
                    const std::string valStr = p.getValue().toString(4096, false, true);
                    if (!valStr.empty() && valStr != "<unset>") {
                        FfiKeyValue kv;
                        kv.key = rust::String(std::string(p.name));
                        kv.value = rust::String(valStr);
                        child.param_overrides.push_back(std::move(kv));
                    }
                }
            } else if (paramBase->symbol.kind == slang::ast::SymbolKind::TypeParameter) {
                const auto& tp = paramBase->symbol.as<slang::ast::TypeParameterSymbol>();
                if (tp.isOverridden()) {
                    FfiKeyValue kv;
                    kv.key = rust::String(std::string(tp.name));
                    kv.value = rust::String(tp.targetType.getType().toString());
                    child.param_overrides.push_back(std::move(kv));
                }
            }
        }

        for (const auto* conn : inst.getPortConnections()) {
            if (conn == nullptr) {
                continue;
            }
            FfiPortConnection fc;
            fc.port_name = rust::String(std::string(conn->port.name));
            const auto* expr = conn->getExpression();
            if (expr != nullptr && !expr->bad()) {
                if (expr->syntax != nullptr) {
                    fc.expr_text = rust::String(trimAscii(expr->syntax->toString()));
                } else if (expr->kind == slang::ast::ExpressionKind::Assignment) {
                    const auto& lhs = expr->as<slang::ast::AssignmentExpression>().left();
                    if (lhs.syntax != nullptr) {
                        fc.expr_text = rust::String(trimAscii(lhs.syntax->toString()));
                    }
                }
                fc.span = makeRangeSpan(*sm_, expr->sourceRange, targetFile_);
                const slang::ast::Expression* portArg = expr;
                if (portArg->kind == slang::ast::ExpressionKind::Assignment) {
                    portArg = &portArg->as<slang::ast::AssignmentExpression>().left();
                }
                while (portArg != nullptr &&
                       portArg->kind == slang::ast::ExpressionKind::Conversion) {
                    portArg = &portArg->as<slang::ast::ConversionExpression>().operand();
                }
                if (const auto* vs = unwrapValueSymbol(portArg)) {
                    fc.has_connected_signal = true;
                    fc.connected_signal = rust::String(std::string(vs->name));

                    const std::string connName(vs->name);
                    if (portArg != nullptr &&
                        (portArg->kind == slang::ast::ExpressionKind::ElementSelect ||
                         portArg->kind == slang::ast::ExpressionKind::RangeSelect)) {
                        const uint32_t symW = std::max<uint32_t>(1U, bitWidth(vs->getType()));
                        const auto [argMsb, argLsb] =
                            extractResolvedSlice(portArg, vs->getType(), symW);
                        fc.expr_text = rust::String(connName + "[" + std::to_string(argMsb) + ":" +
                                                    std::to_string(argLsb) + "]");
                    }
                    if (outputPorts_.contains(connName) &&
                        conn->port.kind == slang::ast::SymbolKind::Port) {
                        const auto dir = conn->port.as<slang::ast::PortSymbol>().direction;
                        if (dir != slang::ast::ArgumentDirection::In) {
                            const uint32_t portW = outputPorts_.at(connName);
                            const uint32_t msb = portW > 0 ? portW - 1 : 0;
                            nonConstDrivers_[connName].emplace_back(msb, 0U);
                        }
                    }

                    FfiSymbolRef bindRef;
                    bindRef.target_name = fc.connected_signal;
                    auto it = symbolIds_.find(connName);
                    if (it != symbolIds_.end()) {
                        bindRef.has_target_symbol_id = true;
                        bindRef.target_symbol_id = it->second;
                    } else {
                        bindRef.has_target_symbol_id = false;
                        bindRef.target_symbol_id = 0;
                    }
                    bindRef.context = FfiRefContext::PortBinding;
                    bindRef.span = fc.span;
                    out_->references.push_back(std::move(bindRef));
                } else {
                    fc.has_connected_signal = false;
                }
            } else {
                fc.has_connected_signal = false;
                fc.span = makeSpan(*sm_, conn->port.location, targetFile_);
            }
            child.connections.push_back(std::move(fc));
        }

        recordSymbol(inst.name, FfiSymbolKind::Instance, inst.getDefinition().name, 0, child.span);

        FfiSymbolRef instRef;
        instRef.target_name = child.module_name;
        instRef.has_target_symbol_id = false;
        instRef.target_symbol_id = 0;
        instRef.context = FfiRefContext::Instantiation;
        instRef.span = child.span;
        out_->references.push_back(std::move(instRef));

        out_->ilm.internal_bbox_refs.push_back(child.instance_name);
        out_->instances.push_back(std::move(child));
    }

    void handle(const slang::ast::UninstantiatedDefSymbol& uninst) {
        FfiChildInstance child;
        child.instance_name = rust::String(std::string(uninst.name));
        child.module_name = rust::String(std::string(uninst.definitionName));
        child.span = makeSpan(*sm_, uninst.location, targetFile_);

        const auto portNames = uninst.getPortNames();
        const auto portConns = uninst.getPortConnections();
        const size_t count = std::max(portNames.size(), portConns.size());
        for (size_t i = 0; i < count; ++i) {
            FfiPortConnection fc;
            if (i < portNames.size()) {
                fc.port_name = rust::String(std::string(portNames[i]));
            }
            fc.has_connected_signal = false;
            fc.span = child.span;
            if (i < portConns.size() && portConns[i] != nullptr &&
                portConns[i]->syntax != nullptr) {
                fc.expr_text = rust::String(trimAscii(portConns[i]->syntax->toString()));
            }
            child.connections.push_back(std::move(fc));
        }

        recordSymbol(uninst.name, FfiSymbolKind::Instance, uninst.definitionName, 0, child.span);

        FfiSymbolRef instRef;
        instRef.target_name = child.module_name;
        instRef.has_target_symbol_id = false;
        instRef.target_symbol_id = 0;
        instRef.context = FfiRefContext::Instantiation;
        instRef.span = child.span;
        out_->references.push_back(std::move(instRef));

        out_->ilm.internal_bbox_refs.push_back(child.instance_name);
        out_->instances.push_back(std::move(child));
    }

    void handle(const slang::ast::NetSymbol& net) {
        if (net.name.empty()) {
            return;
        }
        const auto ti = extractTypeInfo(net.getType());

        const auto span = makeSpan(*sm_, net.location, targetFile_);
        FfiNetDecl decl;
        decl.name = rust::String(std::string(net.name));
        decl.width = ti.width;
        decl.is_signed = ti.isSigned;
        decl.logic_kind = ti.logicKind;
        decl.span = span;
        out_->nets.push_back(std::move(decl));

        recordSymbol(net.name, FfiSymbolKind::Net, ti.typeText, ti.width, span);
        if (const auto* init = net.getInitializer(); init != nullptr && !init->bad()) {
            processNetInitializer(net, ti.width, *init);
            return;
        }
        visitDefault(net);
    }

    void handle(const slang::ast::VariableSymbol& var) {
        if (var.name.empty() || var.flags.has(slang::ast::VariableFlags::CompilerGenerated)) {
            visitDefault(var);
            return;
        }
        if (subroutineDepth_ > 0) {
            return;
        }
        const auto ti = extractTypeInfo(var.getType());

        const auto span = makeSpan(*sm_, var.location, targetFile_);
        FfiNetDecl decl;
        decl.name = rust::String(std::string(var.name));
        decl.width = ti.width;
        decl.is_signed = ti.isSigned;
        decl.logic_kind = ti.logicKind;
        decl.span = span;
        out_->nets.push_back(std::move(decl));

        recordSymbol(var.name, FfiSymbolKind::Variable, ti.typeText, ti.width, span);
        visitDefault(var);
    }

    void handle(const slang::ast::ParameterSymbol& param) {
        if (param.name.empty()) {
            return;
        }
        const auto ti = extractTypeInfo(param.getType());

        const auto kind =
            param.isLocalParam() ? FfiSymbolKind::Localparam : FfiSymbolKind::Parameter;
        recordSymbol(param.name, kind, ti.typeText, ti.width,
                     makeSpan(*sm_, param.location, targetFile_));
    }

    void handle(const slang::ast::TypeParameterSymbol& tparam) {
        if (tparam.name.empty()) {
            return;
        }
        const auto& ty = tparam.targetType.getType();
        recordSymbol(tparam.name, FfiSymbolKind::TypeDef, ty.isError() ? "" : ty.toString(), 0,
                     makeSpan(*sm_, tparam.location, targetFile_));
    }

    void handle(const slang::ast::SubroutineSymbol& sub) {
        if (!sub.name.empty()) {
            const auto kind = sub.subroutineKind == slang::ast::SubroutineKind::Task
                                  ? FfiSymbolKind::Task
                                  : FfiSymbolKind::Function;
            recordSymbol(sub.name, kind, sub.getReturnType().toString(), 0,
                         makeSpan(*sm_, sub.location, targetFile_));
        }
        ++subroutineDepth_;
        visitDefault(sub);
        --subroutineDepth_;
    }

    void handle(const slang::ast::WildcardImportSymbol& imp) {
        if (!imp.packageName.empty()) {
            const auto span = makeSpan(*sm_, imp.location, targetFile_);
            FfiSymbolRef ref;
            ref.target_name = rust::String(std::string(imp.packageName));
            ref.has_target_symbol_id = false;
            ref.target_symbol_id = 0;
            ref.context = FfiRefContext::TypeRef;
            ref.span = span;
            out_->references.push_back(std::move(ref));
        }
    }

    void handle(const slang::ast::ExplicitImportSymbol& imp) {
        if (!imp.packageName.empty()) {
            const auto span = makeSpan(*sm_, imp.location, targetFile_);
            FfiSymbolRef ref;
            ref.target_name =
                rust::String(std::string(imp.packageName) + "::" + std::string(imp.importName));
            ref.has_target_symbol_id = false;
            ref.target_symbol_id = 0;
            ref.context = FfiRefContext::TypeRef;
            ref.span = span;
            out_->references.push_back(std::move(ref));
        }
    }

    void handle(const slang::ast::ContinuousAssignSymbol& assignSym) {
        const auto& expr = assignSym.getAssignment();
        if (expr.bad() || expr.kind != slang::ast::ExpressionKind::Assignment) {
            return;
        }
        const auto& assign = expr.as<slang::ast::AssignmentExpression>();
        const std::string baseHier = std::string(moduleName_) + ".assign";
        processAssignment(assign, baseHier, false);
    }

    void handle(const slang::ast::ProceduralBlockSymbol& proc) {
        if (proc.procedureKind == slang::ast::ProceduralBlockKind::Initial ||
            proc.procedureKind == slang::ast::ProceduralBlockKind::Final) {
            return;
        }
        const bool isSeq = isSequentialProcedure(proc);
        const std::string procHier =
            std::string(moduleName_) + "." +
            std::string(slang::ast::SemanticFacts::getProcedureKindStr(proc.procedureKind)) + "#" +
            std::to_string(++blockSeq_);

        const bool prevSeq = currentSequential_;
        const std::string prevHier = currentProcHier_;
        currentSequential_ = isSeq;
        currentProcHier_ = procHier;

        const auto& body = proc.getBody();
        if (!body.bad()) {
            detectClockReset(body, proc.procedureKind);
            body.visit(*this);
        }

        currentSequential_ = prevSeq;
        currentProcHier_ = prevHier;
    }

    void handle(const slang::ast::AssignmentExpression& assign) {
        if (assign.bad() || subroutineDepth_ > 0) {
            return;
        }
        const std::string base =
            currentProcHier_.empty() ? std::string(moduleName_) : currentProcHier_;
        processAssignment(assign, base, currentSequential_);
    }

    void handle(const slang::ast::ConditionalStatement& stmt) {
        ++conditionalDepth_;
        visitDefault(stmt);
        --conditionalDepth_;
    }

    void handle(const slang::ast::CaseStatement& stmt) {
        ++conditionalDepth_;
        visitDefault(stmt);
        --conditionalDepth_;
    }

    void handle(const slang::ast::PatternCaseStatement& stmt) {
        ++conditionalDepth_;
        visitDefault(stmt);
        --conditionalDepth_;
    }

    void handle(const slang::ast::ForLoopStatement& stmt) {
        for (const auto* init : stmt.initializers) {
            if (init != nullptr) {
                init->visit(*this);
            }
        }
        ++loopDepth_;
        if (stmt.stopExpr != nullptr) {
            stmt.stopExpr->visit(*this);
        }
        // Loop induction steps (`i = i + 1`, `i++`) are synthesis-unrolled counter updates,
        // never hardware combinational feedback edges.
        stmt.body.visit(*this);
        --loopDepth_;
    }

    void handle(const slang::ast::RepeatLoopStatement& stmt) {
        ++loopDepth_;
        visitDefault(stmt);
        --loopDepth_;
    }

    void handle(const slang::ast::ForeachLoopStatement& stmt) {
        ++loopDepth_;
        visitDefault(stmt);
        --loopDepth_;
    }

    void handle(const slang::ast::WhileLoopStatement& stmt) {
        ++loopDepth_;
        visitDefault(stmt);
        --loopDepth_;
    }

    void handle(const slang::ast::DoWhileLoopStatement& stmt) {
        ++loopDepth_;
        visitDefault(stmt);
        --loopDepth_;
    }

    void handle(const slang::ast::ForeverLoopStatement& stmt) {
        ++loopDepth_;
        visitDefault(stmt);
        --loopDepth_;
    }

    void handle(const slang::ast::SignalEventControl& evt) {
        if (evt.bad()) {
            return;
        }
        if (const auto* vs = unwrapValueSymbol(&evt.expr)) {
            if (evt.edge == slang::ast::EdgeKind::PosEdge ||
                evt.edge == slang::ast::EdgeKind::NegEdge) {
                recordClkRstHint(std::string(vs->name), evt.edge);
            }
        }
        visitDefault(evt);
    }

    void finalizeIlm() {
        for (const auto& [portName, role] : clkRstRoles_) {
            FfiPortClkRst entry;
            entry.port_name = rust::String(portName);
            entry.role = role;
            out_->ilm.clock_reset_roles.push_back(std::move(entry));
        }

        auto rangesOverlap = [](uint32_t msbA, uint32_t lsbA, uint32_t msbB, uint32_t lsbB) {
            return !(msbA < lsbB || msbB < lsbA);
        };

        std::unordered_set<std::string> emittedKeys;
        for (size_t i = 0; i < candidateConstOutputs_.size(); ++i) {
            const auto& cand = candidateConstOutputs_[i];
            const std::string portName = toStdString(cand.port_name);

            bool excluded = false;
            if (const auto ncIt = nonConstDrivers_.find(portName); ncIt != nonConstDrivers_.end()) {
                for (const auto& [ncMsb, ncLsb] : ncIt->second) {
                    if (rangesOverlap(cand.msb, cand.lsb, ncMsb, ncLsb)) {
                        excluded = true;
                        break;
                    }
                }
            }
            if (excluded) {
                continue;
            }

            const std::string candVal = toStdString(cand.const_value);
            for (size_t j = 0; j < candidateConstOutputs_.size(); ++j) {
                if (i == j) {
                    continue;
                }
                const auto& other = candidateConstOutputs_[j];
                if (toStdString(other.port_name) == portName &&
                    rangesOverlap(cand.msb, cand.lsb, other.msb, other.lsb) &&
                    toStdString(other.const_value) != candVal) {
                    excluded = true;
                    break;
                }
            }
            if (excluded) {
                continue;
            }

            std::string dedupKey = portName;
            dedupKey.push_back(':');
            dedupKey.append(std::to_string(cand.msb));
            dedupKey.push_back(':');
            dedupKey.append(std::to_string(cand.lsb));
            dedupKey.push_back('=');
            dedupKey.append(candVal);
            if (emittedKeys.insert(std::move(dedupKey)).second) {
                out_->ilm.const_outputs.push_back(cand);
            }
        }

        computeLintIlmHashes(out_->ilm);
    }

  private:
    void extractPorts() {
        for (const auto* sym : topInst_->body.getPortList()) {
            if (sym == nullptr) {
                continue;
            }
            if (sym->kind == slang::ast::SymbolKind::Port) {
                const auto& port = sym->as<slang::ast::PortSymbol>();
                if (port.isNullPort) {
                    continue;
                }
                FfiPortSummary ps;
                ps.name = rust::String(std::string(port.name));
                ps.direction = mapPortDirection(port.direction);

                const auto ti = extractTypeInfo(port.getType());

                ps.width = ti.width;
                ps.msb = ti.msb;
                ps.lsb = ti.lsb;
                ps.is_signed = ti.isSigned;
                ps.logic_kind = ti.logicKind;
                ps.type_text = rust::String(ti.typeText);
                ps.span = makeSpan(*sm_, port.location, targetFile_);

                const std::string portName(port.name);
                if (ps.direction == FfiPortDirection::Input) {
                    inputPorts_[portName] = ti.width;
                } else if (ps.direction == FfiPortDirection::Output) {
                    outputPorts_[portName] = ti.width;
                }
                recordSymbol(port.name, FfiSymbolKind::Port, ti.typeText, ti.width, ps.span);
                out_->ilm.ports.push_back(std::move(ps));
            } else if (sym->kind == slang::ast::SymbolKind::InterfacePort) {
                const auto& ip = sym->as<slang::ast::InterfacePortSymbol>();
                FfiPortSummary ps;
                ps.name = rust::String(std::string(ip.name));
                ps.direction = FfiPortDirection::Interface;
                ps.width = 0;
                ps.msb = 0;
                ps.lsb = 0;
                ps.is_signed = false;
                ps.logic_kind = FfiLogicValueKind::Unknown;
                std::string typeText =
                    ip.interfaceDef != nullptr ? std::string(ip.interfaceDef->name) : "interface";
                if (!ip.modport.empty()) {
                    typeText += ".";
                    typeText += ip.modport;
                }
                ps.type_text = rust::String(typeText);
                ps.span = makeSpan(*sm_, ip.location, targetFile_);

                recordSymbol(ip.name, FfiSymbolKind::Port, typeText, 0, ps.span);
                out_->ilm.ports.push_back(std::move(ps));
            } else if (sym->kind == slang::ast::SymbolKind::MultiPort) {
                const auto& mp = sym->as<slang::ast::MultiPortSymbol>();
                FfiPortSummary ps;
                ps.name = rust::String(std::string(mp.name));
                ps.direction = mapPortDirection(mp.direction);

                const auto ti = extractTypeInfo(mp.getType());

                ps.width = ti.width;
                ps.msb = ti.msb;
                ps.lsb = ti.lsb;
                ps.is_signed = ti.isSigned;
                ps.logic_kind = ti.logicKind;
                ps.type_text = rust::String(ti.typeText);
                ps.span = makeSpan(*sm_, mp.location, targetFile_);

                recordSymbol(mp.name, FfiSymbolKind::Port, ti.typeText, ti.width, ps.span);
                out_->ilm.ports.push_back(std::move(ps));
            }
        }
    }

    void recordSymbol(std::string_view name, FfiSymbolKind kind, std::string_view typeText,
                      uint32_t width, const FfiSourceSpan& span) {
        if (name.empty()) {
            return;
        }
        FfiSymbolDef def;
        def.name = rust::String(std::string(name));
        def.kind = kind;
        def.type_text = rust::String(std::string(typeText));
        def.resolved_width = width;
        def.span = span;
        def.id = computeSymbolId(moduleName_, kind, name, span, occurrences_[std::string(name)]++);
        symbolIds_.try_emplace(std::string(name), def.id);
        out_->symbols.push_back(std::move(def));
    }

    void processNetInitializer(const slang::ast::NetSymbol& net, uint32_t width,
                               const slang::ast::Expression& init) {
        const std::string targetName(net.name);
        const std::string hier =
            std::string(moduleName_) + ".assign@" + std::to_string(++assignSeq_);
        auto span = makeRangeSpan(*sm_, init.sourceRange, targetFile_);
        const uint32_t outMsb = width > 0 ? width - 1 : 0;
        const uint32_t outLsb = 0;

        FfiBitDriverEdge drv;
        drv.driver_hier = rust::String(hier);
        drv.target_net = rust::String(targetName);
        drv.msb = outMsb;
        drv.lsb = outLsb;
        drv.is_sequential = false;
        drv.span = span;
        out_->drivers.push_back(std::move(drv));

        FfiSymbolRef wref;
        wref.target_name = rust::String(targetName);
        auto it = symbolIds_.find(targetName);
        if (it != symbolIds_.end()) {
            wref.has_target_symbol_id = true;
            wref.target_symbol_id = it->second;
        } else {
            wref.has_target_symbol_id = false;
            wref.target_symbol_id = 0;
        }
        wref.context = FfiRefContext::Write;
        wref.span = std::move(span);
        out_->references.push_back(std::move(wref));

        const RhsReadContext readCtx{
            .sm = sm_,
            .consumer = hier,
            .fallbackFile = targetFile_,
            .symbolIds = &symbolIds_,
            .loads = &out_->loads,
            .refs = &out_->references,
        };
        const auto reads = collectRhsReads(init, readCtx);

        if (outputPorts_.contains(targetName)) {
            for (const auto& [inName, inMsb, inLsb] : reads) {
                if (inputPorts_.contains(inName)) {
                    FfiBitFeedthrough ft;
                    ft.in_port = rust::String(inName);
                    ft.in_msb = inMsb;
                    ft.in_lsb = inLsb;
                    ft.out_port = rust::String(targetName);
                    ft.out_msb = outMsb;
                    ft.out_lsb = outLsb;
                    out_->ilm.feedthroughs.push_back(std::move(ft));
                }
            }
            const auto* rhsConst = init.getConstant();
            const std::string constStr =
                (rhsConst != nullptr && !rhsConst->bad()) ? rhsConst->toString() : "";
            if (conditionalDepth_ == 0 && reads.empty() && !constStr.empty()) {
                FfiConstPortSlice cs;
                cs.port_name = rust::String(targetName);
                cs.msb = outMsb;
                cs.lsb = outLsb;
                cs.const_value = rust::String(constStr);
                candidateConstOutputs_.push_back(std::move(cs));
            } else {
                nonConstDrivers_[targetName].emplace_back(outMsb, outLsb);
            }
        }
    }

    void processAssignment(const slang::ast::AssignmentExpression& assign,
                           std::string_view baseHier, bool isSequential) {
        const auto span = makeRangeSpan(*sm_, assign.sourceRange, targetFile_);
        const auto lhsSlices = buildConcatSlices(assign.left());
        const bool singleTarget = lhsSlices.size() == 1;
        const bool isUncondProcPos =
            !isSequential && !currentProcHier_.empty() && conditionalDepth_ == 0 && loopDepth_ == 0;

        if (lhsSlices.empty()) {
            const std::string fallbackHier =
                std::string(baseHier) + "@" + std::to_string(++assignSeq_);
            const RhsReadContext readCtx{
                .sm = sm_,
                .consumer = fallbackHier,
                .fallbackFile = targetFile_,
                .symbolIds = &symbolIds_,
                .loads = &out_->loads,
                .refs = &out_->references,
            };
            (void)collectRhsReads(assign.right(), readCtx);
            return;
        }

        const slang::ast::Expression* rhsUnwrapped = &assign.right();
        while (rhsUnwrapped->kind == slang::ast::ExpressionKind::Conversion &&
               rhsUnwrapped->as<slang::ast::ConversionExpression>().operand().kind ==
                   slang::ast::ExpressionKind::Concatenation) {
            rhsUnwrapped = &rhsUnwrapped->as<slang::ast::ConversionExpression>().operand();
        }
        const bool rhsIsConcat =
            !singleTarget && rhsUnwrapped->kind == slang::ast::ExpressionKind::Concatenation;
        const std::vector<ConcatSlice> rhsSlices =
            rhsIsConcat ? buildConcatSlices(*rhsUnwrapped) : std::vector<ConcatSlice>{};

        for (const auto& lhsSlice : lhsSlices) {
            const std::string targetHier =
                std::string(baseHier) + "@" + std::to_string(++assignSeq_);
            const RhsReadContext readCtx{
                .sm = sm_,
                .consumer = targetHier,
                .fallbackFile = targetFile_,
                .symbolIds = &symbolIds_,
                .loads = &out_->loads,
                .refs = &out_->references,
            };

            std::vector<std::tuple<std::string, uint32_t, uint32_t>> reads;
            if (rhsIsConcat) {
                for (const auto& rhsSlice : rhsSlices) {
                    if (rhsSlice.msb < lhsSlice.lsb || lhsSlice.msb < rhsSlice.lsb) {
                        continue;
                    }
                    const uint32_t ovLo = std::max(lhsSlice.lsb, rhsSlice.lsb);
                    const uint32_t ovHi = std::min(lhsSlice.msb, rhsSlice.msb);
                    const BitSliceRange localSlice{
                        .lo = ovLo - rhsSlice.lsb,
                        .hi = ovHi - rhsSlice.lsb,
                    };
                    if (!tryRecordDirectSubSliceRead(rhsSlice.expr, localSlice, readCtx, reads)) {
                        const auto subReads = collectRhsReads(*rhsSlice.expr, readCtx);
                        reads.insert(reads.end(), subReads.begin(), subReads.end());
                    }
                }
            } else if (singleTarget ||
                       !tryRecordDirectSubSliceRead(
                           &assign.right(), BitSliceRange{.lo = lhsSlice.lsb, .hi = lhsSlice.msb},
                           readCtx, reads)) {
                reads = collectRhsReads(assign.right(), readCtx);
            }

            const auto* lhsSym = unwrapValueSymbol(lhsSlice.expr);
            if (lhsSym == nullptr || lhsSym->name.empty()) {
                continue;
            }
            const std::string targetName(lhsSym->name);
            const auto& ty = lhsSym->getType();
            const uint32_t targetW = std::max<uint32_t>(1U, bitWidth(ty));
            const auto [outMsb, outLsb] = extractResolvedSlice(lhsSlice.expr, ty, targetW);

            bool readsSelf = false;
            if (isUncondProcPos) {
                for (const auto& [inName, inMsb, inLsb] : reads) {
                    if (inName == targetName && !(inMsb < outLsb || outMsb < inLsb)) {
                        readsSelf = true;
                        break;
                    }
                }
            }
            const std::string drvHier =
                (isUncondProcPos && !readsSelf) ? (targetHier + "!init") : targetHier;

            FfiBitDriverEdge drv;
            drv.driver_hier = rust::String(drvHier);
            drv.target_net = rust::String(targetName);
            drv.msb = outMsb;
            drv.lsb = outLsb;
            drv.is_sequential = isSequential;
            drv.span = span;
            out_->drivers.push_back(std::move(drv));

            FfiSymbolRef wref;
            wref.target_name = rust::String(targetName);
            auto it = symbolIds_.find(targetName);
            if (it != symbolIds_.end()) {
                wref.has_target_symbol_id = true;
                wref.target_symbol_id = it->second;
            } else {
                wref.has_target_symbol_id = false;
                wref.target_symbol_id = 0;
            }
            wref.context = FfiRefContext::Write;
            wref.span = span;
            out_->references.push_back(std::move(wref));

            if (outputPorts_.contains(targetName)) {
                if (!isSequential) {
                    for (const auto& [inName, inMsb, inLsb] : reads) {
                        if (inputPorts_.contains(inName)) {
                            FfiBitFeedthrough ft;
                            ft.in_port = rust::String(inName);
                            ft.in_msb = inMsb;
                            ft.in_lsb = inLsb;
                            ft.out_port = rust::String(targetName);
                            ft.out_msb = outMsb;
                            ft.out_lsb = outLsb;
                            out_->ilm.feedthroughs.push_back(std::move(ft));
                        }
                    }
                }

                const auto* rhsConst = singleTarget ? assign.right().getConstant() : nullptr;
                const std::string constStr =
                    (rhsConst != nullptr && !rhsConst->bad()) ? rhsConst->toString() : "";
                if (!isSequential && conditionalDepth_ == 0 && reads.empty() && !constStr.empty()) {
                    FfiConstPortSlice cs;
                    cs.port_name = rust::String(targetName);
                    cs.msb = outMsb;
                    cs.lsb = outLsb;
                    cs.const_value = rust::String(constStr);
                    candidateConstOutputs_.push_back(std::move(cs));
                } else {
                    nonConstDrivers_[targetName].emplace_back(outMsb, outLsb);
                }
            }
        }
    }

    void detectClockReset(const slang::ast::Statement& body,
                          slang::ast::ProceduralBlockKind procKind) {
        if (procKind != slang::ast::ProceduralBlockKind::AlwaysFF &&
            procKind != slang::ast::ProceduralBlockKind::Always) {
            return;
        }
        // Check first conditional inside TimedStatement for async reset pattern.
        if (body.kind == slang::ast::StatementKind::Timed) {
            const auto& timed = body.as<slang::ast::TimedStatement>();
            if (timed.timing.kind == slang::ast::TimingControlKind::EventList) {
                const auto& list = timed.timing.as<slang::ast::EventListControl>();
                for (const auto* ev : list.events) {
                    if (ev != nullptr && ev->kind == slang::ast::TimingControlKind::SignalEvent) {
                        const auto& se = ev->as<slang::ast::SignalEventControl>();
                        if (const auto* vs = unwrapValueSymbol(&se.expr)) {
                            recordClkRstHint(std::string(vs->name), se.edge);
                        }
                    }
                }
            }
        }
    }

    void recordClkRstHint(const std::string& signal, slang::ast::EdgeKind edge) {
        if (!inputPorts_.contains(signal)) {
            return;
        }
        std::string lower;
        lower.reserve(signal.size());
        for (char c : signal) {
            lower.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
        }
        const bool looksLikeReset =
            lower.find("rst") != std::string::npos || lower.find("reset") != std::string::npos;
        FfiClkRstRole role = FfiClkRstRole::Clock;
        if (looksLikeReset) {
            role = (edge == slang::ast::EdgeKind::NegEdge) ? FfiClkRstRole::AsyncResetActiveLow
                                                           : FfiClkRstRole::AsyncResetActiveHigh;
        }
        clkRstRoles_.try_emplace(signal, role);
    }

    const slang::ast::InstanceSymbol* topInst_;
    const slang::SourceManager* sm_;
    std::string_view targetFile_;
    FfiModuleIr* out_;
    std::string moduleName_;

    std::unordered_map<std::string, uint64_t> symbolIds_;
    std::unordered_map<std::string, uint32_t> occurrences_;
    std::unordered_map<std::string, uint32_t> inputPorts_;
    std::unordered_map<std::string, uint32_t> outputPorts_;
    std::unordered_map<std::string, FfiClkRstRole> clkRstRoles_;
    std::vector<FfiConstPortSlice> candidateConstOutputs_;
    std::unordered_map<std::string, std::vector<std::pair<uint32_t, uint32_t>>> nonConstDrivers_;
    int conditionalDepth_ = 0;
    int loopDepth_ = 0;
    int subroutineDepth_ = 0;
    bool currentSequential_ = false;
    std::string currentProcHier_;
    uint64_t blockSeq_ = 0;
    uint64_t assignSeq_ = 0;
};

uint64_t computeParamHash(const rust::Vec<FfiKeyValue>& overrides) {
    if (overrides.empty()) {
        return 0;
    }
    std::vector<std::pair<std::string, std::string>> sorted;
    sorted.reserve(overrides.size());
    for (const auto& kv : overrides) {
        sorted.emplace_back(toStdString(kv.key), toStdString(kv.value));
    }
    std::ranges::sort(sorted);
    Fnv1a64 h;
    h.updateU64(sorted.size());
    for (const auto& [k, v] : sorted) {
        h.updateStr(k);
        h.updateStr(v);
    }
    return h.finish();
}

// Hash the exact buffers Slang consumed, including nested and conditional
// includes. Reading files again here would race the parser's snapshot.
void recordPreprocessor(const slang::syntax::SyntaxTree& tree, const slang::SourceManager& sm,
                        uint64_t options, FfiFileParseSummary& summary) {
    Fnv1a64 hash;
    hash.updateU64(options);
    for (const auto& inc : tree.getIncludeDirectives()) {
        if (inc.buffer) {
            const auto path = sm.getFullPath(inc.buffer.id).string();
            hash.updateStr(path);
            hash.updateStr(inc.buffer.data);
            summary.includes.push_back(rust::String(path));
        }
    }
    summary.preprocessor_hash = hash.finish();
}

} // namespace

FfiFileParseSummary SlangSession::upsert_file(rust::Str path,
                                              rust::Slice<const rust::Str> include_dirs,
                                              rust::Str content,
                                              rust::Slice<const rust::Str> defines) {
    FfiFileParseSummary summary;
    summary.ok = false;
    summary.path = rust::String(toStdString(path));

    try {
        const std::string pathStr = toStdString(path);
        const std::string_view contentView = toSv(content);
        const uint64_t contentHash = hashString(contentView);
        const uint64_t preprocHash = hashPreproc(include_dirs, defines);
        summary.content_hash = contentHash;

        auto it = treeCache_.find(pathStr);
        if (it != treeCache_.end() && it->second.contentHash == contentHash &&
            it->second.preprocHash == preprocHash && it->second.tree != nullptr) {
            ++syntaxTreeCacheHits_;
            summary.cache_hit = true;

            const auto& tree = it->second.tree;
            recordPreprocessor(*tree, sourceManager_, preprocHash, summary);
            const auto unitImports = collectUnitImports(tree->root());
            StubHeaderExtractor extractor(&sourceManager_, pathStr, &unitImports, &summary);
            tree->root().visit(extractor);
            collectDiagnostics(sourceManager_, tree->diagnostics(), pathStr, summary.diagnostics);
            summary.ok = true;
            return summary;
        }

        ++syntaxTreeCacheMisses_;
        summary.cache_hit = false;

        slang::parsing::PreprocessorOptions ppOpts;
        for (const auto& dir : include_dirs) {
            ppOpts.additionalIncludePaths.emplace_back(toSv(dir));
        }
        for (const auto& def : defines) {
            ppOpts.predefines.emplace_back(toSv(def));
        }

        slang::Bag bag;
        bag.set(ppOpts);

        auto tree =
            slang::syntax::SyntaxTree::fromText(contentView, sourceManager_, pathStr, "", bag);
        if (tree == nullptr) {
            summary.error_message = rust::String("SyntaxTree::fromText returned null");
            return summary;
        }

        CachedTreeEntry entry;
        entry.contentHash = contentHash;
        entry.preprocHash = preprocHash;
        entry.tree = tree;
        treeCache_[pathStr] = std::move(entry);

        recordPreprocessor(*tree, sourceManager_, preprocHash, summary);
        const auto unitImports = collectUnitImports(tree->root());
        StubHeaderExtractor extractor(&sourceManager_, pathStr, &unitImports, &summary);
        tree->root().visit(extractor);
        collectDiagnostics(sourceManager_, tree->diagnostics(), pathStr, summary.diagnostics);

        summary.ok = true;
        return summary;
    } catch (const std::exception& ex) {
        summary.ok = false;
        summary.error_message = rust::String(ex.what());
        return summary;
    } catch (...) {
        summary.ok = false;
        summary.error_message = rust::String("unknown C++ exception in upsert_file");
        return summary;
    }
}

void SlangSession::seed_header(rust::Str path, rust::Str content) {
    sourceManager_.assignText(toSv(path), toSv(content));
}

bool SlangSession::remove_file(rust::Str path) {
    try {
        return treeCache_.erase(toStdString(path)) > 0;
    } catch (...) {
        return false;
    }
}

FfiSandboxElabResult SlangSession::elaborate_module_sandbox(const FfiSandboxElabRequest& req) {
    FfiSandboxElabResult result;
    result.ok = false;

    try {
        ++sandboxElaborations_;

        const std::string targetModule = toStdString(req.target_module);
        const std::string targetFile = toStdString(req.target_file);
        const uint64_t paramHash = computeParamHash(req.param_overrides);

        result.module_ir.module_name = rust::String(targetModule);
        result.module_ir.param_hash = paramHash;
        result.module_ir.source_file = rust::String(targetFile);
        result.module_ir.span =
            makeSpan(sourceManager_, slang::SourceLocation::NoLocation, targetFile);
        result.module_ir.ilm.schema_version = kLintIlmSchemaVersion;
        result.module_ir.ilm.module_name = rust::String(targetModule);
        result.module_ir.ilm.param_hash = paramHash;

        auto targetIt = treeCache_.find(targetFile);
        if (targetIt == treeCache_.end() || targetIt->second.tree == nullptr) {
            result.error_message =
                rust::String("target_file not registered in SlangSession: " + targetFile);
            return result;
        }

        slang::ast::CompilationOptions compOpts;
        compOpts.flags = slang::ast::CompilationFlags::AllowTopLevelIfacePorts |
                         slang::ast::CompilationFlags::AllowInvalidTop;
        compOpts.topModules.insert(targetModule);
        for (const auto& kv : req.param_overrides) {
            compOpts.paramOverrides.push_back(toStdString(kv.key) + "=" + toStdString(kv.value));
        }

        slang::Bag compBag;
        compBag.set(compOpts);
        slang::ast::Compilation compilation(compBag);

        std::unordered_set<const slang::syntax::SyntaxTree*> addedTrees;

        for (const auto& pkgFile : req.package_files) {
            const std::string pkgPath = toStdString(pkgFile);
            auto pkgIt = treeCache_.find(pkgPath);
            if (pkgIt != treeCache_.end() && pkgIt->second.tree != nullptr) {
                if (addedTrees.insert(pkgIt->second.tree.get()).second) {
                    compilation.addSyntaxTree(pkgIt->second.tree);
                }
            }
        }

        if (addedTrees.insert(targetIt->second.tree.get()).second) {
            compilation.addSyntaxTree(targetIt->second.tree);
        }

        for (const auto& stubIn : req.child_stubs) {
            const std::string stubMod = toStdString(stubIn.module_name);
            if (stubMod == targetModule) {
                continue;
            }
            StubKey key{.moduleName = stubMod, .stubTextHash = stubIn.stub_text_hash};
            auto stubIt = stubCache_.find(key);
            std::shared_ptr<slang::syntax::SyntaxTree> stubTree;
            if (stubIt != stubCache_.end() && stubIt->second != nullptr) {
                ++stubCacheHits_;
                stubTree = stubIt->second;
            } else {
                ++stubCacheMisses_;
                const std::string stubName = "<stub>/" + stubMod + ".sv";
                stubTree = slang::syntax::SyntaxTree::fromText(
                    std::string_view(stubIn.stub_text.data(), stubIn.stub_text.size()),
                    sourceManager_, stubName, "");
                if (stubTree != nullptr) {
                    stubCache_.emplace(std::move(key), stubTree);
                }
            }
            if (stubTree != nullptr && addedTrees.insert(stubTree.get()).second) {
                compilation.addSyntaxTree(stubTree);
            }
        }

        // Mandatory Slang Elaboration + DFA + Diagnostic ordering:
        // 1) getAllDiagnostics() -> 2) freeze() -> 3) AnalysisManager::analyze()
        const auto frontDiags = compilation.getAllDiagnostics();
        compilation.freeze();

        slang::analysis::AnalysisOptions analysisOpts;
        analysisOpts.flags = slang::analysis::AnalysisFlags::CheckUnused |
                             slang::analysis::AnalysisFlags::CheckShadow;
        slang::analysis::AnalysisManager analysisManager(analysisOpts);
        analysisManager.analyze(compilation);
        const auto dfaDiags = analysisManager.getDiagnostics();

        const auto& diagSm = compilation.getSourceManager() != nullptr
                                 ? *compilation.getSourceManager()
                                 : sourceManager_;
        collectDiagnostics(diagSm, frontDiags, targetFile, result.module_ir.diagnostics);
        collectDiagnostics(diagSm, dfaDiags, targetFile, result.module_ir.diagnostics);

        const auto& root = compilation.getRoot();
        const slang::ast::InstanceSymbol* topInst = nullptr;
        for (const auto* inst : root.topInstances) {
            if (inst != nullptr &&
                (inst->getDefinition().name == targetModule || inst->name == targetModule)) {
                topInst = inst;
                break;
            }
        }

        if (topInst != nullptr) {
            TopModuleExtractor extractor(topInst, &diagSm, targetFile, &result.module_ir);
            topInst->visit(extractor);
            extractor.finalizeIlm();
        } else {
            computeLintIlmHashes(result.module_ir.ilm);
        }

        result.ok = true;
        return result;
    } catch (const std::exception& ex) {
        result.ok = false;
        result.error_message = rust::String(ex.what());
        return result;
    } catch (...) {
        result.ok = false;
        result.error_message = rust::String("unknown C++ exception in elaborate_module_sandbox");
        return result;
    }
}

FfiBridgeMetrics SlangSession::metrics() const {
    FfiBridgeMetrics out{};
    out.syntax_tree_cache_hits = syntaxTreeCacheHits_;
    out.syntax_tree_cache_misses = syntaxTreeCacheMisses_;
    out.stub_cache_hits = stubCacheHits_;
    out.stub_cache_misses = stubCacheMisses_;
    out.sandbox_elaborations = sandboxElaborations_;
    return out;
}

std::unique_ptr<SlangSession> create_slang_session() { return std::make_unique<SlangSession>(); }

} // namespace vericore::bridge
