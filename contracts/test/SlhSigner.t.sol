// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {console} from "forge-std/Test.sol";
import {SlhSigner} from "../src/SlhSigner.sol";
import {SlhBase} from "./SlhBase.sol";

/// Signatures in vectors.json come from the wedgie's own signer (mp/slh/slh.c), which OpenSSL also accepts.
contract SlhSignerTest is SlhBase {
    function test_good_and_bad() public {
        V[] memory vs = vectors();
        assertEq(vs.length, 6);
        for (uint256 i = 0; i < vs.length; i++) {
            V memory v = vs[i];
            SlhSigner s = new SlhSigner(v.seed, v.root, v.fast);
            uint256 g = gasleft();
            bool ok = s.verify(v.hash, v.sig);
            g -= gasleft();
            console.log(v.fast ? "128f" : "128s", v.sig.length, g);
            assertTrue(ok);
            assertEq(s.isValidSignature(v.hash, v.sig), bytes4(0x1626ba7e));
            bytes memory data = abi.encodePacked("some bytes", i);
            assertEq(s.isValidSignature(data, v.sig), bytes4(0xffffffff));
            // another hash, a short signature, the other key
            assertFalse(s.verify(bytes32(uint256(v.hash) ^ 1), v.sig));
            assertFalse(new SlhSigner(v.seed, bytes16(uint128(v.root) ^ 1), v.fast).verify(v.hash, v.sig));
            assertFalse(new SlhSigner(bytes16(uint128(v.seed) ^ 1), v.root, v.fast).verify(v.hash, v.sig));
            assertFalse(new SlhSigner(v.seed, v.root, !v.fast).verify(v.hash, v.sig));
            // one bit wrong, at 40 places across the signature
            for (uint256 n = 0; n < 40; n++) {
                uint256 at = (n * v.sig.length) / 40 + (n % 16);
                bytes memory bad = bytes.concat(v.sig);
                bad[at] = bytes1(uint8(bad[at]) ^ uint8(1 << (n % 8)));
                assertFalse(s.verify(v.hash, bad));
            }
        }
    }

    /// A signature of the wrong length is refused before any hashing: with 30,000 gas, far too little for
    /// one honest check (700,000 and up), the contract still answers, and the answer is no.
    function test_wrong_length() public {
        V[] memory vs = vectors();
        for (uint256 i = 0; i < vs.length; i++) {
            V memory v = vs[i];
            SlhSigner s = new SlhSigner(v.seed, v.root, v.fast);
            SlhSigner other = new SlhSigner(v.seed, v.root, !v.fast);
            uint256 n = v.sig.length;
            assertEq(n, sigLen(v.fast));
            uint256[12] memory lens = [0, 1, 15, 16, 32, n - 16, n - 1, n + 1, n + 16, n + 32, 2 * n, sigLen(!v.fast)];
            for (uint256 k = 0; k < lens.length; k++) {
                bytes memory sig = new bytes(lens[k]);
                for (uint256 b = 0; b < sig.length; b++) sig[b] = v.sig[b % n];
                (bool ran, bool yes) = askGas(address(s), abi.encodeCall(SlhSigner.verify, (v.hash, sig)), 30000);
                assertTrue(ran, "a wrong length must be answered, not run out of gas");
                assertFalse(yes);
                assertEq(s.isValidSignature(v.hash, sig), bytes4(0xffffffff));
                assertEq(s.isValidSignature(abi.encodePacked(v.hash), sig), bytes4(0xffffffff));
                assertFalse(other.verify(v.hash, sig));         // the other set, with either length
            }
        }
    }

    // Too little gas, and a broken SHA-256 precompile: Gas.t.sol. NIST's vectors: Acvp.t.sol.
    // Random keys against OpenSSL: Fuzz.t.sol.
}
