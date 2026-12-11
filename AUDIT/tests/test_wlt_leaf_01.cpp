#include "quickpay/wallet/leaf_store.hpp"

#include <atomic>
#include <cassert>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <set>
#include <string>
#include <thread>
#include <vector>

namespace fs = std::filesystem;
using namespace quickpay::wallet;

static void write_raw(const std::string& path, const std::string& data) {
    std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
    assert(static_cast<bool>(ofs));
    ofs.write(data.data(), static_cast<std::streamsize>(data.size()));
    ofs.flush();
    assert(static_cast<bool>(ofs));
}

int main() {
    const std::string base = (fs::temp_directory_path() / "qp_wlt_leaf_01_test").string();
    fs::remove_all(base);
    fs::create_directories(base);

    const std::string pk1 = "03665a9d6fd4283a8ab39fb57039b55c6499ec6c73539e431a4daeb10d0a78c189";
    const std::string pk2 = "03717cc738740059511cda7e8156c984759343a47cf7bbd3f5768bf1a89372aa11";

    // 1. Valid used-leaf database
    {
        std::string w = base + "/w1.json";
        write_raw(w + ".leaves.json", "{\"" + pk1 + "\":[0,1,2]}\n");
        auto s = load_wallet_used_leaves(w, pk1);
        assert((s == std::set<uint32_t>{0, 1, 2}));
        assert(next_wallet_unused_leaf(w, pk1) == 3);
        std::cout << "[PASS 01/14] Valid used-leaf database\n";
    }

    // 2. Empty JSON database "{}"
    {
        std::string w = base + "/w2.json";
        write_raw(w + ".leaves.json", "{}\n");
        auto s = load_wallet_used_leaves(w, pk1);
        assert(s.empty());
        assert(next_wallet_unused_leaf(w, pk1) == 0);
        std::cout << "[PASS 02/14] Empty JSON database\n";
    }

    // 3. Missing database
    {
        std::string w = base + "/w3_missing.json";
        auto s = load_wallet_used_leaves(w, pk1);
        assert(s.empty());
        assert(reserve_next_wallet_leaf(w, pk1) == 0);
        assert(load_wallet_used_leaves(w, pk1).count(0) == 1);
        std::cout << "[PASS 03/14] Missing database initializes safely\n";
    }

    // 4. Corrupted JSON (must fail closed, never return leaf #0)
    {
        std::string w = base + "/w4.json";
        write_raw(w + ".leaves.json", "{corrupted json!!!");
        bool threw = false;
        try { (void)next_wallet_unused_leaf(w, pk1); } catch (const std::exception&) { threw = true; }
        assert(threw);
        threw = false;
        try { (void)reserve_next_wallet_leaf(w, pk1); } catch (const std::exception&) { threw = true; }
        assert(threw);
        std::cout << "[PASS 04/14] Corrupted JSON fails closed\n";
    }

    // 5. Truncated JSON (0-byte file & mid-token truncation)
    {
        std::string w = base + "/w5.json";
        write_raw(w + ".leaves.json", "");
        bool threw = false;
        try { (void)load_wallet_used_leaves(w, pk1); } catch (const std::exception&) { threw = true; }
        assert(threw);

        write_raw(w + ".leaves.json", "{\"" + pk1 + "\":[0,1,");
        threw = false;
        try { (void)reserve_next_wallet_leaf(w, pk1); } catch (const std::exception&) { threw = true; }
        assert(threw);
        std::cout << "[PASS 05/14] Truncated JSON (0-byte & mid-token) fails closed\n";
    }

    // 6. Invalid leaf index (-1, 128, non-int)
    {
        std::string w = base + "/w6.json";
        for (const std::string& bad : {
                 "{\"" + pk1 + "\":[-1]}",
                 "{\"" + pk1 + "\":[128]}",
                 "{\"" + pk1 + "\":[\"bad\"]}"}) {
            write_raw(w + ".leaves.json", bad);
            bool threw = false;
            try { (void)load_wallet_used_leaves(w, pk1); } catch (const std::exception&) { threw = true; }
            assert(threw);
        }
        std::cout << "[PASS 06/14] Invalid leaf index (-1, 128, string) fails closed\n";
    }

    // 7. Duplicate leaf records
    {
        std::string w = base + "/w7.json";
        write_raw(w + ".leaves.json", "{\"" + pk1 + "\":[0,1,1,2]}");
        bool threw = false;
        try { (void)load_wallet_used_leaves(w, pk1); } catch (const std::exception&) { threw = true; }
        assert(threw);
        std::cout << "[PASS 07/14] Duplicate leaf records fail closed\n";
    }

    // 8. Interrupted file write (leftover .tmp while main DB intact)
    {
        std::string w = base + "/w8.json";
        write_raw(w + ".leaves.json", "{\"" + pk1 + "\":[0,1]}\n");
        write_raw(w + ".leaves.json.tmp", "{\"" + pk1 + "\":[0"); // simulated partial .tmp
        assert((load_wallet_used_leaves(w, pk1) == std::set<uint32_t>{0, 1}));
        assert(reserve_next_wallet_leaf(w, pk1) == 2);
        assert((load_wallet_used_leaves(w, pk1) == std::set<uint32_t>{0, 1, 2}));
        std::cout << "[PASS 08/14] Interrupted .tmp write preserves main DB\n";
    }

    // 9. Disk write failure
    {
        std::string w = base + "/w9.json";
        write_raw(w + ".leaves.json", "{\"" + pk1 + "\":[0]}\n");
        LeafStoreTestHooks hooks;
        hooks.simulate_write_failure = true;
        bool threw = false;
        try { (void)reserve_next_wallet_leaf(w, pk1, {}, true, &hooks); } catch (const std::exception&) { threw = true; }
        assert(threw);
        assert((load_wallet_used_leaves(w, pk1) == std::set<uint32_t>{0}));
        std::cout << "[PASS 09/14] Disk write failure aborts signing & preserves leaf #0\n";
    }

    // 10. Failed atomic replacement
    {
        std::string w = base + "/w10.json";
        write_raw(w + ".leaves.json", "{\"" + pk1 + "\":[0,1]}\n");
        LeafStoreTestHooks hooks;
        hooks.simulate_replace_failure = true;
        bool threw = false;
        try { (void)reserve_next_wallet_leaf(w, pk1, {}, true, &hooks); } catch (const std::exception&) { threw = true; }
        assert(threw);
        assert((load_wallet_used_leaves(w, pk1) == std::set<uint32_t>{0, 1}));
        std::cout << "[PASS 10/14] Failed atomic replacement aborts signing & preserves DB\n";
    }

    // 11. Concurrent signing requests (8 threads -> strictly 8 unique leaves, 0 collisions)
    {
        std::string w = base + "/w11.json";
        write_raw(w + ".leaves.json", "{\"" + pk1 + "\":[0,1],\"" + pk2 + "\":[5]}\n");
        std::vector<int64_t> allocated(8, -1);
        std::vector<std::thread> threads;
        for (int i = 0; i < 8; ++i) {
            threads.emplace_back([&, i]() {
                allocated[i] = reserve_next_wallet_leaf(w, pk1);
            });
        }
        for (auto& t : threads) t.join();
        std::set<int64_t> uniq(allocated.begin(), allocated.end());
        assert(uniq.size() == 8);
        assert(*uniq.begin() == 2 && *uniq.rbegin() == 9);
        assert(load_wallet_used_leaves(w, pk2) == std::set<uint32_t>{5});
        std::cout << "[PASS 11/14] Concurrent signing (8 threads) allocated 8 unique leaves [2..9]\n";
    }

    // 12. Application crash during persistence (abort before atomic replace)
    {
        std::string w = base + "/w12.json";
        write_raw(w + ".leaves.json", "{\"" + pk1 + "\":[0,1,2]}\n");
        LeafStoreTestHooks hooks;
        hooks.before_atomic_replace = [](const std::string&) {
            throw std::runtime_error("Simulated SIGKILL before atomic replace");
        };
        bool crashed = false;
        try { (void)reserve_next_wallet_leaf(w, pk1, {}, true, &hooks); } catch (const std::exception&) { crashed = true; }
        assert(crashed);
        // After restart, [0,1,2] remain intact and leaf 3 is next (never #0)
        assert(reserve_next_wallet_leaf(w, pk1) == 3);
        std::cout << "[PASS 12/14] Simulated crash during persistence preserves [0..2] & resumes at 3\n";
    }

    // 13. Application restart preserves reserved leaves
    {
        std::string w = base + "/w13.json";
        int64_t l0 = reserve_next_wallet_leaf(w, pk1);
        int64_t l1 = reserve_next_wallet_leaf(w, pk1);
        assert(l0 == 0 && l1 == 1);
        // Fresh read simulating restart
        assert((load_wallet_used_leaves(w, pk1) == std::set<uint32_t>{0, 1}));
        assert(reserve_next_wallet_leaf(w, pk1) == 2);
        std::cout << "[PASS 13/14] Application restart preserves reserved leaves [0,1] -> 2\n";
    }

    // 14. Recovery after corruption (quarantine corrupt file + restore from on-chain used leaves)
    {
        std::string w = base + "/w14.json";
        write_raw(w + ".leaves.json", "{corrupt!!!");
        bool blocked = false;
        try { (void)reserve_next_wallet_leaf(w, pk1); } catch (const std::exception&) { blocked = true; }
        assert(blocked);
        // Explicit operator recovery: move corrupt file aside & reconstruct from on-chain used set {0,1,2,3}
        fs::rename(w + ".leaves.json", w + ".leaves.json.corrupt.bak");
        std::set<uint32_t> on_chain_used{0, 1, 2, 3};
        int64_t safe_next = reserve_next_wallet_leaf(w, pk1, on_chain_used);
        assert(safe_next == 4);
        assert((load_wallet_used_leaves(w, pk1) == std::set<uint32_t>{4}));
        std::cout << "[PASS 14/14] Recovery after corruption safely reserves leaf #4\n";
    }

    fs::remove_all(base);
    std::cout << "ALL 14 WLT-LEAF-01 REGRESSION TESTS PASSED\n";
    return 0;
}
