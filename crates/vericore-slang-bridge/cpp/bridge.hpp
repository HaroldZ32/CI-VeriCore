#pragma once

#include <cstdint>
#include <memory>
#include <string>
#include <unordered_map>

#include "rust/cxx.h"
#include "slang/syntax/SyntaxTree.h"
#include "slang/text/SourceManager.h"

namespace vericore::bridge {

struct FfiBridgeMetrics;
struct FfiFileParseSummary;
struct FfiSandboxElabRequest;
struct FfiSandboxElabResult;

struct StubKey {
    std::string moduleName;
    uint64_t stubTextHash = 0;

    bool operator==(const StubKey& other) const = default;
};

struct StubKeyHash {
    size_t operator()(const StubKey& key) const noexcept {
        size_t h = std::hash<std::string>{}(key.moduleName);
        h ^=
            std::hash<uint64_t>{}(key.stubTextHash) + 0x9e3779b97f4a7c15ULL + (h << 6U) + (h >> 2U);
        return h;
    }
};

struct CachedTreeEntry {
    uint64_t contentHash = 0;
    uint64_t preprocHash = 0;
    std::shared_ptr<slang::syntax::SyntaxTree> tree;
};

class SlangSession {
  public:
    SlangSession() = default;
    ~SlangSession() = default;

    SlangSession(const SlangSession&) = delete;
    SlangSession& operator=(const SlangSession&) = delete;
    SlangSession(SlangSession&&) = delete;
    SlangSession& operator=(SlangSession&&) = delete;

    FfiFileParseSummary upsert_file(rust::Str path, rust::Slice<const rust::Str> include_dirs,
                                    rust::Str content, rust::Slice<const rust::Str> defines);
    void seed_header(rust::Str path, rust::Str content);
    bool remove_file(rust::Str path);
    FfiSandboxElabResult elaborate_module_sandbox(const FfiSandboxElabRequest& req);
    [[nodiscard]] FfiBridgeMetrics metrics() const;

  private:
    // Lifetime invariant: sourceManager_ MUST be declared before treeCache_ and stubCache_
    // so cached SyntaxTrees are destroyed before SourceManager (reverse declaration order).
    slang::SourceManager sourceManager_;
    std::unordered_map<std::string, CachedTreeEntry> treeCache_;
    std::unordered_map<StubKey, std::shared_ptr<slang::syntax::SyntaxTree>, StubKeyHash> stubCache_;

    uint64_t syntaxTreeCacheHits_ = 0;
    uint64_t syntaxTreeCacheMisses_ = 0;
    uint64_t stubCacheHits_ = 0;
    uint64_t stubCacheMisses_ = 0;
    uint64_t sandboxElaborations_ = 0;
};

std::unique_ptr<SlangSession> create_slang_session();

} // namespace vericore::bridge
