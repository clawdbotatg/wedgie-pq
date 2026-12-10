// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {console} from "forge-std/Test.sol";
import {SlhSigner} from "../src/SlhSigner.sol";
import {BothSigner} from "../src/BothSigner.sol";
import {SlhSafeFactory} from "../src/SlhSafeFactory.sol";
import {BothSafeFactory} from "../src/BothSafeFactory.sol";
import {BothSafeTest, ISafe2} from "./Both.t.sol";

interface ISafe5 {
    function addOwnerWithThreshold(address owner, uint256 threshold) external;
    function removeOwner(address prev, address owner, uint256 threshold) external;
    function VERSION() external view returns (string memory);
}
interface I1271b { function isValidSignature(bytes32, bytes calldata) external view returns (bytes4); }
interface IHandler5 { function getMessageHashForSafe(address safe, bytes memory message) external view returns (bytes32); }

/// The SLH-DSA both-keys Safe (wedgie.dev/slhdsasafe) against what is really on chain: the deployed
/// BothSafeFactory and SlhSafeFactory, the chain's own P-256 precompile. Ethereum and Base, each:
///   forge test --ffi --evm-version osaka --match-contract SlhForkTest --fork-url <an Alchemy URL> -vv
/// No fork: it skips. A fork where 0x100 is not a P-256 check, or where the factory's code is not this
/// source's: it FAILS (never a stand-in contract: a real Safe has none).
contract SlhForkTest is BothSafeTest {
    BothSafeFactory constant REAL = BothSafeFactory(0xAFC14d51bf3aCf40c3c33409eB29e6265E24729b);
    SlhSafeFactory constant REAL_ONE = SlhSafeFactory(0xe664b6eAD25E3BfC8b054D27b99dcF475dA74947);
    bytes32 constant BOTH_FACTORY_CODE = 0xcf7baac2582126d7afee151d2824a17700b5296258593cdfa89e0514fc0a5c89; // gitleaks:allow (a code hash)
    bytes32 constant ONE_FACTORY_CODE = 0x7cf47661d1c9f26d8bbcab6a2c4484d67f898a11811f471246ca2881823ff6f4; // gitleaks:allow (a code hash)
    address constant HANDLER5 = 0xfd0732Dc9E303f09fCEf3a7388Ad10A83459Ec99;

    function on() internal returns (bool) {
        if (FACTORY.code.length == 0) {
            vm.skip(true, "no fork: needs --ffi --evm-version osaka --fork-url <an Alchemy URL, Ethereum or Base>");
            return false;
        }
        require(block.chainid == 1 || block.chainid == 8453, "Ethereum or Base only");
        // the precompile itself: yes to a good signature, no to a bad one. No stand-in.
        (uint256 x, uint256 y) = vm.publicKeyP256(KEY);
        bytes32 h = sha256("p256");
        (bytes32 r, bytes32 s) = vm.signP256(KEY, h);
        (bool ok, bytes memory out) = P256.staticcall(abi.encode(h, r, s, x, y));
        require(ok && out.length == 32 && uint256(bytes32(out)) == 1, "0x100 is not P-256 here: run with --evm-version osaka");
        (ok, out) = P256.staticcall(abi.encode(h ^ bytes32(uint256(1)), r, s, x, y));
        require(ok && !(out.length == 32 && uint256(bytes32(out)) == 1), "0x100 says yes to a bad signature");
        // what is on chain is this source, built as foundry.toml says (evm cancun; --evm-version osaka here only
        // gives forge's own EVM the precompile, and would compile other bytes: so the hashes are written out.
        // test_factories_are_this_source checks them against the build, without --evm-version)
        require(address(REAL).codehash == BOTH_FACTORY_CODE, "BothSafeFactory on chain is not this source");
        require(address(REAL_ONE).codehash == ONE_FACTORY_CODE, "SlhSafeFactory on chain is not this source");
        return true;
    }

    function keys() internal returns (uint256 x, uint256 y, bytes16 seed, bytes16 root) {
        (x, y) = vm.publicKeyP256(KEY);
        (root,) = slh(true, bytes32(0));
        seed = bytes16(vm.parseBytes(string.concat("0x", SEED)));
    }

    /// Made by the real factory, sent with both keys; every lesser signature refused.
    function test_real_factory_make_and_send() public {
        if (!on()) return;
        (uint256 x, uint256 y, bytes16 seed, bytes16 root) = keys();
        address saidOwner = REAL.ownerOf(x, y, seed, root, true);
        address saidSafe = REAL.safeOf(x, y, seed, root, true, 0);
        (address o, address s) = REAL.make(x, y, seed, root, true, 0);
        assertEq(o, saidOwner);
        assertEq(s, saidSafe);
        assertEq(new BothSafeFactory().safeOf(x, y, seed, root, true, 0), s);     // no address depends on the factory
        BothSigner owner = BothSigner(o);
        assertEq(owner.curve(), REAL.curveOf(x, y));
        assertEq(owner.slh(), REAL.slhOf(seed, root, true));
        assertEq(SlhSigner(owner.slh()).pkRoot(), root);
        assertEq(SlhSigner(owner.slh()).pkSeed(), seed);
        assertTrue(SlhSigner(owner.slh()).fast());
        ISafe2 safe = ISafe2(s);
        assertEq(ISafe5(s).VERSION(), "1.4.1");
        assertEq(safe.getOwners().length, 1);
        assertEq(safe.getOwners()[0], o);

        vm.deal(s, 1 ether);
        uint256 had = TO.balance;
        bytes32 h = hashOf(safe, 0.25 ether, "", TO);
        bytes memory a = curve(KEY, h);
        (, bytes memory b) = slh(true, owner.slhHash(h));
        (, bytes memory raw) = slh(true, h);
        (, bytes memory otherHash) = slh(true, owner.slhHash(h ^ bytes32(uint256(1))));

        address slhAt = owner.slh();
        address curveAt = owner.curve();
        bytes memory other = curve(0xB0B, h);
        vm.expectRevert(bytes("GS024")); exec(safe, TO, 0.25 ether, "", packed(o, abi.encode(a, hex"")));        // the chip key alone
        vm.expectRevert(bytes("GS024")); exec(safe, TO, 0.25 ether, "", packed(o, abi.encode(hex"", b)));        // the SLH-DSA key alone
        vm.expectRevert(bytes("GS024")); exec(safe, TO, 0.25 ether, "", packed(o, abi.encode(a, raw)));          // SLH-DSA over the raw hash
        vm.expectRevert(bytes("GS024")); exec(safe, TO, 0.25 ether, "", packed(o, abi.encode(a, otherHash)));    // SLH-DSA over another hash
        vm.expectRevert(bytes("GS024")); exec(safe, TO, 0.25 ether, "", packed(o, abi.encode(other, b)));  // another chip key
        vm.expectRevert(bytes("GS024")); exec(safe, TO, 0.5 ether, "", packed(o, abi.encode(a, b)));             // another amount
        vm.expectRevert(bytes("GS026")); exec(safe, TO, 0.25 ether, "", packed(slhAt, raw));               // each signer as the owner
        vm.expectRevert(bytes("GS026")); exec(safe, TO, 0.25 ether, "", packed(curveAt, a));
        b[9000] ^= 0x01;
        vm.expectRevert(bytes("GS024")); exec(safe, TO, 0.25 ether, "", packed(o, abi.encode(a, b)));            // one bit wrong
        b[9000] ^= 0x01;
        assertEq(TO.balance, had);

        // another chain: the SLH-DSA half was for this one
        assertTrue(owner.verify(h, abi.encode(a, b)));
        uint256 here = vm.getChainId();     // not block.chainid: via-IR reads that late, after vm.chainId
        vm.chainId(here == 1 ? 8453 : 1);
        assertFalse(owner.verify(h, abi.encode(a, b)));
        vm.chainId(here);

        bytes memory sigs = packed(o, abi.encode(a, b));
        bytes memory call_ = abi.encodeCall(ISafe2.execTransaction, (TO, 0.25 ether, "", 0, 0, 0, 0, address(0), payable(0), sigs));
        uint256 zeros;
        for (uint256 i = 0; i < call_.length; i++) if (call_[i] == 0) zeros++;
        uint256 g = gasleft();
        (bool ok,) = s.call(call_);
        g -= gasleft();
        assertTrue(ok);
        assertEq(TO.balance - had, 0.25 ether);
        uint256 tokens = zeros + (call_.length - zeros) * 4;
        uint256 intrinsic = 21000 + zeros * 4 + (call_.length - zeros) * 16;
        uint256 floor_ = 21000 + tokens * 10;                              // EIP-7623
        console.log("chain", block.chainid);
        console.log("  both keys, SLH-DSA-128f: run", g, "calldata bytes", call_.length);
        console.log("  whole transaction (21000 + calldata + run)", intrinsic + g, "EIP-7623 floor", floor_);
        vm.expectRevert(bytes("GS024")); exec(safe, TO, 0.25 ether, "", sigs);                                   // again: the nonce moved on
    }

    /// A Safe signed message (1.4.1) needs both keys and is tied to its Safe.
    function test_message_needs_both_and_is_tied() public {
        if (!on()) return;
        (uint256 x, uint256 y, bytes16 seed, bytes16 root) = keys();
        (address o, address s0) = REAL.make(x, y, seed, root, true, 0);
        (, address s1) = REAL.make(x, y, seed, root, true, 1);
        bytes32 d = keccak256("an order");
        bytes32 mh = IHandler5(HANDLER5).getMessageHashForSafe(s0, abi.encode(d));
        bytes memory a = curve(KEY, mh);
        (, bytes memory b) = slh(true, BothSigner(o).slhHash(mh));
        (, bytes memory raw) = slh(true, mh);
        assertEq(I1271b(s0).isValidSignature(d, packed(o, abi.encode(a, b))), bytes4(0x1626ba7e));
        vm.expectRevert(); I1271b(s1).isValidSignature(d, packed(o, abi.encode(a, b)));      // the sibling Safe
        vm.expectRevert(); I1271b(s0).isValidSignature(d, packed(o, abi.encode(a, hex"")));
        vm.expectRevert(); I1271b(s0).isValidSignature(d, packed(o, abi.encode(hex"", b)));
        vm.expectRevert(); I1271b(s0).isValidSignature(d, packed(o, abi.encode(a, raw)));
        vm.deal(s0, 1 ether);                                                                 // a message is no transaction
        vm.expectRevert(bytes("GS024")); exec(ISafe2(s0), TO, 0.25 ether, "", packed(o, abi.encode(a, b)));
    }

    /// A one-key Safe (PQ Safe Signer 12, the real old factory) moves to both keys: it adds the both-keys owner,
    /// then that owner, with both keys, signs the old one off. Never swapOwner. Its address stays.
    function test_one_key_safe_adds_then_removes() public {
        if (!on()) return;
        (uint256 x, uint256 y, bytes16 seed, bytes16 root) = keys();
        (address old, address s) = REAL_ONE.make(seed, root, true, 0);
        ISafe2 safe = ISafe2(s);
        vm.deal(s, 1 ether);
        address both = REAL.ensure(x, y, seed, root, true);
        assertEq(both, REAL.ownerOf(x, y, seed, root, true));
        assertEq(REAL.ensure(x, y, seed, root, true), both);

        bytes memory add = abi.encodeCall(ISafe5.addOwnerWithThreshold, (both, 1));
        (, bytes memory sig) = slh(true, hashOf(safe, 0, add, s));
        assertTrue(exec(safe, s, 0, add, packed(old, sig)));
        assertEq(safe.getOwners().length, 2);
        assertEq(safe.getOwners()[0], both);

        bytes memory rm = abi.encodeCall(ISafe5.removeOwner, (both, old, 1));
        bytes32 h = hashOf(safe, 0, rm, s);
        (, bytes memory b) = slh(true, BothSigner(both).slhHash(h));
        vm.expectRevert(bytes("GS024"));                                   // the new owner with one key: no
        exec(safe, s, 0, rm, packed(both, abi.encode(hex"", b)));
        assertTrue(exec(safe, s, 0, rm, packed(both, abi.encode(curve(KEY, h), b))));
        assertEq(safe.getOwners().length, 1);
        assertEq(safe.getOwners()[0], both);

        h = hashOf(safe, 0.25 ether, "", TO);
        (, bytes memory alone) = slh(true, h);
        vm.expectRevert(bytes("GS026"));                                   // the old owner is no owner now
        exec(safe, TO, 0.25 ether, "", packed(old, alone));
        (, b) = slh(true, BothSigner(both).slhHash(h));
        uint256 had = TO.balance;
        assertTrue(exec(safe, TO, 0.25 ether, "", packed(both, abi.encode(curve(KEY, h), b))));
        assertEq(TO.balance - had, 0.25 ether);
    }

    /// What a real app signed on a virtual wedgie (test/wedgie.json), through the real factory's contracts and
    /// the real precompile: taken on its chain, refused for another hash and on another chain.
    function test_wedgie_bytes_on_the_real_contracts() public {
        if (!on()) return;
        string memory j = vm.readFile("test/wedgie.json");
        uint256 chain = vm.parseJsonUint(j, ".chainId");
        bytes32 hash = vm.parseJsonBytes32(j, ".hash");
        bytes memory sig = vm.parseJsonBytes(j, ".signature");
        uint256 here = vm.getChainId();     // not block.chainid: via-IR reads that late, after vm.chainId
        address o = REAL.ensure(uint256(vm.parseJsonBytes32(j, ".x")), uint256(vm.parseJsonBytes32(j, ".y")),
            bytes16(vm.parseJsonBytes(j, ".seed")), bytes16(vm.parseJsonBytes(j, ".root")), true);
        assertEq(o, vm.parseJsonAddress(j, ".owner"));
        vm.chainId(chain);
        assertEq(BothSigner(o).isValidSignature(hash, sig), bytes4(0x1626ba7e));
        assertEq(BothSigner(o).isValidSignature(hash ^ bytes32(uint256(1)), sig), bytes4(0xffffffff));
        vm.chainId(chain == 1 ? 8453 : 1);
        assertEq(BothSigner(o).isValidSignature(hash, sig), bytes4(0xffffffff));
        vm.chainId(here);
    }
}
