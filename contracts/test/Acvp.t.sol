// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {console} from "forge-std/Test.sol";
import {SlhSigner} from "../src/SlhSigner.sol";
import {SlhBase} from "./SlhBase.sol";

/// NIST's own test vectors (ACVP, SLH-DSA FIPS 205), the SHA2-128s and SHA2-128f cases, through the contract.
/// test/acvp/*.json is cut from usnistgov/ACVP-Server by tools/acvp_trim.py.
///
/// The contract signs for one kind of message only: 0x00 0x00 | a 32-byte hash. No NIST case has that
/// shape (theirs are 1 to 8,192 bytes, most with a context string or a pre-hash). So no case can go in
/// through `verify` as it is. What the contract does with the message is one SHA-256 call:
///     SHA-256(R | PK.seed | PK.root | 0x00 0x00 | hash)
/// Here that one call is answered (vm.mockCall) with the real SHA-256 over NIST's message instead:
///     SHA-256(R | PK.seed | PK.root | M')
/// Everything after it is the contract's own code and the real precompile: the digest split, FORS, WOTS,
/// the hypertree, the root check, the length check. Not covered here: that the contract builds that first
/// call's input right. Fuzz.t.sol covers that with real 32-byte hashes.
contract AcvpTest is SlhBase {
    // fields in a-z order, as Foundry reads JSON objects
    struct Ver {
        bool fast;
        string id;
        bytes mprime;
        bool pass;
        string reason;
        bytes root;
        bytes seed;
        bytes sig;
    }

    struct Gen {
        bool det;
        bool fast;
        string id;
        bytes mprime;
        bytes root;
        bytes seed;
        bytes sig;
        bytes skPrf;
        bytes skSeed;
    }

    /// The contract's answer for NIST's message mprime. Also checks the stand-in hash alone is refused.
    function nist(bool fast, bytes memory seed, bytes memory root, bytes memory mprime, bytes memory sig, string memory id)
        internal returns (bool ok)
    {
        SlhSigner s = new SlhSigner(bytes16(seed), bytes16(root), fast);
        bytes32 hash = keccak256(mprime);                       // any 32 bytes: its SHA-256 call is replaced
        assertFalse(ask(s, hash, sig), string.concat(id, ": passed without NIST's message"));
        bytes16 r = bytes16(sig);
        bytes32 real = sha256(abi.encodePacked(r, bytes16(seed), bytes16(root), mprime));
        vm.mockCall(SHA256, abi.encodePacked(r, bytes16(seed), bytes16(root), bytes2(0), hash), abi.encode(real));
        ok = ask(s, hash, sig);
        vm.clearMockedCalls();
    }

    function run_sigver(bool fast) internal {
        Ver[] memory cs = abi.decode(vm.parseJson(vm.readFile("test/acvp/sigver.json")), (Ver[]));
        assertEq(cs.length, 84);
        uint256 good;
        uint256 bad;
        for (uint256 i = 0; i < cs.length; i++) {
            Ver memory c = cs[i];
            if (c.fast != fast) continue;
            bool ok = nist(c.fast, c.seed, c.root, c.mprime, c.sig, c.id);
            assertEq(ok, c.pass, string.concat(c.id, ": ", c.reason));
            if (c.pass) good++; else bad++;
        }
        console.log(fast ? "128f sigVer: accepted, refused, as NIST says" : "128s sigVer: accepted, refused, as NIST says", good, bad);
        assertEq(good, 6);
        assertEq(bad, 36);
    }

    function test_acvp_sigver_128s() public { run_sigver(false); }
    function test_acvp_sigver_128f() public { run_sigver(true); }

    /// NIST's sigGen signatures are all good ones: the contract must accept each. One bit off: refuse.
    function run_siggen(bool fast, bool det) internal {
        Gen[] memory cs = abi.decode(vm.parseJson(vm.readFile("test/acvp/siggen.json")), (Gen[]));
        assertEq(cs.length, 104);
        uint256 n;
        for (uint256 i = 0; i < cs.length; i++) {
            Gen memory c = cs[i];
            if (c.fast != fast || c.det != det) continue;
            assertTrue(nist(c.fast, c.seed, c.root, c.mprime, c.sig, c.id), c.id);
            flip(c.sig, uint256(keccak256(bytes(c.id))) % (8 * c.sig.length));
            assertFalse(nist(c.fast, c.seed, c.root, c.mprime, c.sig, c.id), string.concat(c.id, ": one bit off"));
            n++;
        }
        assertEq(n, 26);
    }

    function test_acvp_siggen_128s_deterministic() public { run_siggen(false, true); }
    function test_acvp_siggen_128s_randomized() public { run_siggen(false, false); }
    function test_acvp_siggen_128f_deterministic() public { run_siggen(true, true); }
    function test_acvp_siggen_128f_randomized() public { run_siggen(true, false); }
}
