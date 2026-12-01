// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {console} from "forge-std/Test.sol";
import {SlhSigner} from "../src/SlhSigner.sol";
import {SlhBase} from "./SlhBase.sol";

/// Random keys and messages, signed outside by two signers that share no code: OpenSSL (3.5 or newer) and
/// the wedgie's own (mp/slh/slh.c). The contract must accept what they sign and refuse every changed copy.
///   forge test --ffi --match-contract FuzzTest -vv
/// Without --ffi the signed tests skip. Each run: one key, three good signatures, `FLIPS` one-bit changes
/// and about 80 other changes (see `run`). A run stays under the 1,073,741,824 gas a test may use.
contract FuzzTest is SlhBase {
    uint256 rng;
    uint256 refused;        // changed signatures refused in this run

    function rnd(uint256 below) internal returns (uint256) {
        rng = uint256(keccak256(abi.encode(rng)));
        return rng % below;
    }

    /// tools/fuzz_sign.py: both roots, then four signatures (see that file).
    function signed(bool fast, bytes memory key, bytes32 a, bytes32 b) internal returns (bytes memory) {
        string[] memory c = new string[](6);
        c[0] = "python3";
        c[1] = "../tools/fuzz_sign.py";
        c[2] = fast ? "1" : "0";
        c[3] = string(cut(bytes(vm.toString(key)), 2, 98));
        c[4] = string(cut(bytes(vm.toString(a)), 2, 66));
        c[5] = string(cut(bytes(vm.toString(b)), 2, 66));
        try vm.ffi(c) returns (bytes memory out) {
            return out;
        } catch {
            vm.skip(true, "needs --ffi, python3, cc and OpenSSL 3.5 or newer (tools/fuzz_sign.py)");
            return "";
        }
    }

    function no(SlhSigner s, bytes32 hash, bytes memory sig, string memory what) internal {
        if (ask(s, hash, sig)) {
            console.log("ACCEPTED A BAD SIGNATURE:", what);
            console.logBytes32(hash);
            console.logBytes(sig);
            fail();
        }
        if (refused % 16 == 0) {            // now and then, the EIP-1271 door too
            uint256 free;
            assembly { free := mload(0x40) }
            assertEq(s.isValidSignature(hash, sig), bytes4(0xffffffff), what);
            assembly { mstore(0x40, free) }
        }
        refused++;
    }

    function resize(bytes memory b, uint256 to) internal returns (bytes memory o) {
        o = new bytes(to);
        for (uint256 i = 0; i < to; i++) o[i] = i < b.length ? b[i] : bytes1(uint8(rnd(256)));
    }

    /// o = a, with bytes from..to taken from b.
    function splice(bytes memory a, bytes memory b, uint256 from, uint256 to) internal pure returns (bytes memory o) {
        o = bytes.concat(a);
        for (uint256 i = from; i < to; i++) o[i] = b[i];
    }

    /// Refuse a with bytes from..to taken from b. Two good signatures by one key share pieces (the paths
    /// near the top of the hypertree), so a join can come out as a unchanged: that one is skipped.
    function noJoin(SlhSigner s, bytes32 hash, bytes memory a, bytes memory b, uint256 from, uint256 to, string memory what) internal {
        bytes memory w = splice(a, b, from, to);
        if (keccak256(w) == keccak256(a)) return;
        no(s, hash, w, what);
    }

    function run(bool fast, uint256 seed, uint256 flips) internal {
        rng = seed;
        bytes memory key = abi.encodePacked(keccak256(abi.encode("key", seed)), bytes16(keccak256(abi.encode("seed", seed))));
        bytes memory data = resize("", 1 + rnd(300));           // stands for what a Safe hands over
        bytes32 a = keccak256(data);
        bytes32 b = keccak256(abi.encode(a));
        uint256 n = sigLen(fast);
        bytes memory out = signed(fast, key, a, b);
        assertEq(out.length, 32 + 4 * n, "signer output");

        // the two signers agree on the public key, and (both deterministic) on every byte of the signature
        bytes16 root = bytes16(out);
        assertEq(root, bytes16(cut(out, 16, 32)), "OpenSSL and slh.c: different roots");
        bytes memory sig = cut(out, 32, 32 + n);                // OpenSSL, deterministic
        bytes memory other = cut(out, 32 + n, 32 + 2 * n);      // OpenSSL, fresh randomness: same message, another R
        bytes memory sigB = cut(out, 32 + 3 * n, 32 + 4 * n);   // OpenSSL, message b
        assertEq(keccak256(sig), keccak256(cut(out, 32 + 2 * n, 32 + 3 * n)), "OpenSSL and slh.c: different signatures");
        assertTrue(keccak256(sig) != keccak256(other));

        bytes16 pkSeed = bytes16(cut(key, 32, 48));
        SlhSigner s = new SlhSigner(pkSeed, root, fast);
        assertTrue(ask(s, a, sig), "refused OpenSSL's and slh.c's signature");
        assertTrue(ask(s, a, other), "refused OpenSSL's randomized signature");
        assertTrue(ask(s, b, sigB), "refused OpenSSL's signature of b");
        assertEq(s.isValidSignature(a, sig), bytes4(0x1626ba7e));
        assertEq(s.isValidSignature(data, sig), bytes4(0x20c13b0b));
        assertEq(s.isValidSignature(data, other), bytes4(0x20c13b0b));

        // one bit wrong, anywhere
        for (uint256 i = 0; i < flips; i++) {
            bytes memory base = i % 3 == 0 ? other : sig;
            uint256 bit = rnd(8 * n);
            flip(base, bit);
            no(s, a, base, "one bit flipped");
            flip(base, bit);
        }
        // cut short
        uint256[8] memory shorter = [0, 1, 16, n - 16, n - 1, rnd(n), rnd(n), n - 1 - rnd(64)];
        for (uint256 i = 0; i < 8; i++) no(s, a, cut(sig, 0, shorter[i]), "cut short");
        // made longer
        uint256[5] memory longer = [n + 1, n + 16, n + 32, n + 1 + rnd(600), n + 1 + rnd(20000)];
        for (uint256 i = 0; i < 5; i++) no(s, a, resize(sig, longer[i]), "made longer");
        // the other parameter set: its length, its contract
        uint256 m = sigLen(!fast);
        SlhSigner t = new SlhSigner(pkSeed, root, !fast);
        no(s, a, resize(sig, m), "the other set's length");
        no(t, a, sig, "the other set's contract");
        no(t, a, resize(sig, m), "the other set's contract and length");
        // two 16-byte pieces swapped
        for (uint256 i = 0; i < 16; i++) {
            uint256 x = 16 * rnd(n / 16);
            uint256 y = 16 * rnd(n / 16);
            if (keccak256(cut(sig, x, x + 16)) == keccak256(cut(sig, y, y + 16))) continue;
            bytes memory w = bytes.concat(sig);
            for (uint256 j = 0; j < 16; j++) (w[x + j], w[y + j]) = (sig[y + j], sig[x + j]);
            no(s, a, w, "two pieces swapped");
        }
        // one 16-byte piece replaced: zeros, ones, the same piece of another good signature
        for (uint256 i = 0; i < 4; i++) {
            uint256 x = 16 * rnd(n / 16);
            bytes memory w = bytes.concat(sig);
            for (uint256 j = 0; j < 16; j++) w[x + j] = 0;
            no(s, a, w, "a piece zeroed");
            for (uint256 j = 0; j < 16; j++) w[x + j] = 0xff;
            no(s, a, w, "a piece all ones");
            noJoin(s, a, sig, sigB, x, x + 16, "a piece from another message's signature");
            noJoin(s, a, sig, other, x, x + 16, "a piece from this message's other signature");
        }
        // parts of two good signatures joined: R, the FORS part, the hypertree, a random run
        uint256 fors = fast ? 16 * (1 + 33 * 7) : 16 * (1 + 14 * 13);
        for (uint256 i = 0; i < 2; i++) {
            bytes memory from = i == 0 ? sigB : other;
            noJoin(s, a, sig, from, 0, 16, "R from another signature");
            noJoin(s, a, sig, from, 16, fors, "FORS from another signature");
            noJoin(s, a, sig, from, fors, n, "hypertree from another signature");
            noJoin(s, a, sig, from, 0, fors, "R and FORS from another signature");
            uint256 x = rnd(n - 1);
            noJoin(s, a, sig, from, x, x + 1 + rnd(n - x - 1), "a run from another signature");
        }
        // wrong message
        no(s, a, sigB, "another message's signature");
        no(s, b, sig, "another message");
        no(s, bytes32(0), sig, "message zero");
        for (uint256 i = 0; i < 8; i++) no(s, a ^ bytes32(1 << rnd(256)), sig, "one bit of the message flipped");
        bytes memory data2 = bytes.concat(data);
        flip(data2, rnd(8 * data2.length));
        assertEq(s.isValidSignature(data2, sig), bytes4(0xffffffff), "one bit of the data flipped");
        assertEq(s.isValidSignature(abi.encodePacked(a), sig), bytes4(0xffffffff), "the hash handed in as data");
        refused += 2;
        // wrong key
        for (uint256 i = 0; i < 4; i++) {
            no(new SlhSigner(pkSeed ^ bytes16(uint128(1 << rnd(128))), root, fast), a, sig, "one bit of PK.seed flipped");
            no(new SlhSigner(pkSeed, root ^ bytes16(uint128(1 << rnd(128))), fast), a, sig, "one bit of PK.root flipped");
        }
        no(new SlhSigner(root, pkSeed, fast), a, sig, "seed and root swapped");
        no(new SlhSigner(bytes16(0), bytes16(0), fast), a, sig, "key zero");
        // junk of the right length
        no(s, a, new bytes(n), "all zeros");
        no(s, a, resize("", n), "random bytes");
        // the call itself cut short, so some of the signature is missing: a revert or a no, never a yes
        bytes memory whole = abi.encodeCall(SlhSigner.verify, (a, sig));
        for (uint256 i = 0; i < 4; i++) {
            bytes memory part = cut(whole, 0, 100 + rnd(n - 1));
            (, bool yes) = askGas(address(s), part, 30_000_000);
            assertFalse(yes, "yes to a call cut short");
            refused++;
        }
        assertGe(refused, flips + 60);
        console.log(fast ? "128f: changed signatures refused in this run" : "128s: changed signatures refused in this run", refused);
    }

    /// forge-config: default.fuzz.runs = 40
    function testFuzz_128f(uint256 seed) public { run(true, seed, 200); }

    /// forge-config: default.fuzz.runs = 40
    function testFuzz_128s(uint256 seed) public { run(false, seed, 750); }

    /// No signer needed: random bytes of the right length are never a signature, for any key and message.
    function testFuzz_junk(bytes16 seed, bytes16 root, bytes32 hash, uint256 salt, bool fast) public {
        rng = salt;
        SlhSigner s = new SlhSigner(seed, root, fast);
        for (uint256 i = 0; i < 3; i++) no(s, hash, resize("", sigLen(fast)), "random bytes");
        no(s, hash, new bytes(sigLen(fast)), "all zeros");
        no(s, hash, "", "empty");
    }
}
