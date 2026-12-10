// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

// Checks of what the review of 2026-12-10 said (MYTHOS-12-10.md). Needs --ffi for the signed ones.
import {console} from "forge-std/Test.sol";
import {BothSigner} from "../src/BothSigner.sol";
import {LeanKey} from "../src/LeanKey.sol";
import {SphincsSafeFactory} from "../src/SphincsSafeFactory.sol";
import {LeanSphincsCode} from "../src/LeanSphincsCode.sol";
import {SphincsBase, YesSigner4} from "./Sphincs.t.sol";

contract Ret {
    bytes r;
    constructor(bytes memory r_) { r = r_; }
    fallback() external {
        bytes memory x = r;
        assembly { return(add(x, 32), mload(x)) }
    }
}

contract AuditCheck is SphincsBase {
    bytes32 constant H = keccak256("a Safe transaction");

    function test_verifier_address() public {
        assertEq(new SphincsSafeFactory().verifier(), 0x141120F50842B1334d7237d300cc5Dd003eA28cD);
    }

    function test_constructor_words() public {
        bytes memory c = type(LeanKey).creationCode;
        bytes32 p = bytes32(bytes18(keccak256("p")));
        bytes32 r = bytes32(bytes18(keccak256("r")));
        uint256 v = uint256(uint160(address(0xBEEF)));
        assertEq(deploy(abi.encodePacked(c, p | bytes32(uint256(1)), r, v)), address(0), "junk under P");
        assertEq(deploy(abi.encodePacked(c, p, r | bytes32(uint256(1)), v)), address(0), "junk under root");
        assertEq(deploy(abi.encodePacked(c, p, r, v | (1 << 160))), address(0), "junk over the address");
        address a = deploy(abi.encodePacked(c, p, r, v));
        address b = deploy(abi.encodePacked(c, p, r, v, hex"00"));
        assertTrue(a != address(0) && b != address(0) && a != b);
        assertEq(a.codehash, b.codehash);
    }

    function test_verifier_answers() public {
        bytes memory s = new bytes(SIG);
        bytes18 z;
        LeanKey k = key(z, z, address(new Ret(abi.encode(uint256(2)))));
        vm.expectRevert();
        k.verify(bytes32(0), s);
        k = key(z, z, address(new Ret(hex"01")));
        vm.expectRevert();
        k.verify(bytes32(0), s);
        k = key(z, z, address(new Ret("")));
        vm.expectRevert();
        k.verify(bytes32(0), s);
        k = key(z, z, address(new Ret(abi.encode(uint256(1), uint256(7)))));
        assertTrue(k.verify(bytes32(0), s));
    }

    /// The device signer gives the same bytes for the same message twice.
    function test_signer_is_deterministic() public {
        if (!ffiOn()) return;
        (,, bytes memory s1) = lsp(seedOf("one"), H);
        (,, bytes memory s2) = lsp(seedOf("one"), H);
        assertEq(keccak256(s1), keccak256(s2));
    }

    /// BothSigner on little gas: never a yes below the cost of a check; how often a valid pair gets a clean no.
    function test_both_gas_sweep() public {
        if (!ffiOn()) return;
        address v = deploy(LeanSphincsCode.CODE);
        (bytes18 p, bytes18 root,) = lsp(seedOf("one"), H);
        address k = address(key(p, root, v));
        bytes memory a = hex"aa01";
        BothSigner b = new BothSigner(address(new YesSigner4(H, a)), k);
        (,, bytes memory tied) = lsp(seedOf("one"), b.slhHash(H));
        bytes memory call_ = abi.encodeWithSelector(0x1626ba7e, H, abi.encode(a, tied));
        uint256 need;
        uint256 falseNo;
        uint256 reverts;
        uint256 firstNo;
        uint256 lastNo;
        for (uint256 g = 2000; g < 200000; g += 97) {
            (bool ok, bytes memory out) = address(b).staticcall{gas: g}(call_);
            bool yes = ok && out.length == 32 && bytes4(bytes32(out)) == 0x1626ba7e;
            if (yes && need == 0) need = g;
            if (yes) assertTrue(g >= 80000, "a yes on less gas than a check costs");
            if (need != 0) assertTrue(yes, "a no above the least gas for a yes");
            if (!ok) reverts++;
            if (ok && !yes) {
                falseNo++;
                if (firstNo == 0) firstNo = g;
                lastNo = g;
            }
        }
        console.log("least gas for a yes through BothSigner, about", need);
        console.log("steps that reverted", reverts);
        console.log("steps where a valid pair got a clean no", falseNo);
        console.log("  from gas", firstNo);
        console.log("  to gas", lastNo);
    }

    /// One blob given as both signatures (aliased offsets) is still judged twice.
    function test_aliased_offsets() public {
        if (!ffiOn()) return;
        address v = deploy(LeanSphincsCode.CODE);
        (bytes18 p, bytes18 root,) = lsp(seedOf("one"), H);
        address k = address(key(p, root, v));
        BothSigner probe = new BothSigner(address(1), k);
        probe;
        // the curve signer accepts exactly the PQ signature bytes: then one blob is both, and both said yes
        // the curve signer accepts something else: the aliased blob fails
        bytes memory a = hex"aa01";
        BothSigner b = new BothSigner(address(new YesSigner4(H, a)), k);
        (,, bytes memory tied) = lsp(seedOf("one"), b.slhHash(H));
        bytes memory aliased = abi.encodePacked(uint256(0x40), uint256(0x40), uint256(tied.length), tied, new bytes(18));
        assertFalse(b.verify(H, aliased));
        bytes memory aliasedA = abi.encodePacked(uint256(0x40), uint256(0x40), uint256(a.length), a, new bytes(30));
        assertFalse(b.verify(H, aliasedA));
        // 64 zero bytes: two empty strings
        assertFalse(b.verify(H, new bytes(64)));
    }
}
