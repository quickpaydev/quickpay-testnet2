import json
import os
import shutil
import subprocess
import tempfile

WALLET_EXE = r"d:\coding\QuickPay Blockchain\quickpay-chain\build\quickpay_wallet.exe"

def main():
    tmp = tempfile.mkdtemp(prefix="qp_mp_wallet_")
    try:
        wpath = os.path.join(tmp, "mp_wallet.json")
        # 1. Generate keypair in mp_wallet.json
        r = subprocess.run([WALLET_EXE, "--wallet", wpath, "--network", "testnet", "new-address", "alice"],
                           capture_output=True, text=True, check=True)
        addr = r.stdout.strip().splitlines()[-1].strip()
        assert addr and addr.startswith("q"), f"Unexpected address output: {r.stdout}"
        print(f"[SETUP] Created wallet {wpath} addr={addr}")

        # 2. Launch 4 independent quickpay_wallet.exe OS processes simultaneously
        procs = []
        for i in range(4):
            p = subprocess.Popen(
                [WALLET_EXE, "--wallet", wpath, "--network", "testnet",
                 "sign-tx", addr, addr, "1.00000000", "0.01000000", str(i)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
            )
            procs.append((i, p))

        leaves = []
        for i, p in procs:
            out, err = p.communicate(timeout=30)
            assert p.returncode == 0, f"Process {i} failed rc={p.returncode}: {err}"
            tx = json.loads(out.strip())
            leaf = int.from_bytes(bytes.fromhex(tx["sig"][:8]), "little")
            leaves.append(leaf)
            print(f"[MP-SIGN proc={i}] rc=0 allocated leaf={leaf}")

        assert len(set(leaves)) == 4, f"Duplicate leaf allocated across processes: {leaves}"
        assert sorted(leaves) == [0, 1, 2, 3], f"Expected [0,1,2,3], got {sorted(leaves)}"
        print("[PASS MP-1] 4 simultaneous OS processes allocated 4 distinct WOTS+ leaves [0,1,2,3]")

        # 3. Restart / sequential sign must resume at leaf #4
        r5 = subprocess.run(
            [WALLET_EXE, "--wallet", wpath, "--network", "testnet",
             "sign-tx", addr, addr, "1.00000000", "0.01000000", "4"],
            capture_output=True, text=True, check=True
        )
        leaf5 = int.from_bytes(bytes.fromhex(json.loads(r5.stdout.strip())["sig"][:8]), "little")
        assert leaf5 == 4, f"Expected leaf 4 after restart, got {leaf5}"
        print(f"[PASS MP-2] Post-restart sign allocated leaf={leaf5}")

        # 4. Corrupted .leaves.json must fail closed in real CLI process
        with open(wpath + ".leaves.json", "w", encoding="utf-8") as f:
            f.write("{corrupt_json!!!")
        r_bad = subprocess.run(
            [WALLET_EXE, "--wallet", wpath, "--network", "testnet",
             "sign-tx", addr, addr, "1.00000000", "0.01000000", "5"],
            capture_output=True, text=True
        )
        assert r_bad.returncode != 0, "Corrupted .leaves.json unexpectedly succeeded!"
        print(f"[PASS MP-3] Corrupted .leaves.json failed closed (rc={r_bad.returncode})")
        print("ALL MULTI-PROCESS OS WALLET TESTS PASSED")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

if __name__ == "__main__":
    main()
