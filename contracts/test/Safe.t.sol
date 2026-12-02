// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test, console} from "forge-std/Test.sol";
import {SlhSigner} from "../src/SlhSigner.sol";
import {SlhSafeFactory} from "../src/SlhSafeFactory.sol";

interface IFactory {
    function createProxyWithNonce(address singleton, bytes memory initializer, uint256 saltNonce) external returns (address);
}

interface ISafe {
    function setup(address[] calldata owners, uint256 threshold, address to, bytes calldata data, address fallbackHandler,
        address paymentToken, uint256 payment, address payable paymentReceiver) external;
    function getTransactionHash(address to, uint256 value, bytes calldata data, uint8 operation, uint256 safeTxGas,
        uint256 baseGas, uint256 gasPrice, address gasToken, address refundReceiver, uint256 nonce) external view returns (bytes32);
    function execTransaction(address to, uint256 value, bytes calldata data, uint8 operation, uint256 safeTxGas,
        uint256 baseGas, uint256 gasPrice, address gasToken, address payable refundReceiver, bytes memory signatures)
        external payable returns (bool);
}

/// A real Safe 1.4.1 whose only owner is an SLH-DSA key sends ETH. Needs a fork (it skips without one) and
/// --ffi for the C signer, which it builds itself:
///   forge test --ffi --match-contract SafeTest --fork-url <an Alchemy URL> -vv
contract SafeTest is Test {
    address constant FACTORY = 0x4e1DCf7AD4e460CfD30791CCC4F9c8a4f820ec67;
    address constant SAFE_L2 = 0x29fcB43b46531BcA003ddC8FCB67FFE91900C762;
    address constant HANDLER = 0xfd0732Dc9E303f09fCEf3a7388Ad10A83459Ec99;
    // the C signer, built for this computer when it is missing or older than its source
    string constant HOST = "mkdir -p cache && { test cache/slhhost -nt ../mp/slh/slh.c || cc -O2 -DSLH_HOST -o cache/slhhost ../mp/slh/slh.c; }";
    string constant SK = "000102030405060708090a0b0c0d0e0f";
    string constant PRF = "101112131415161718191a1b1c1d1e1f";
    string constant SEED = "202122232425262728292a2b2c2d2e2f";

    function sign(bool fast, bytes32 hash) internal returns (bytes16 root, bytes memory sig) {
        string[] memory c = new string[](3);
        c[0] = "bash";
        c[1] = "-c";
        // root and signature, one hex string
        c[2] = string.concat(HOST, " && cache/slhhost ", fast ? "1 " : "0 ", SK, " ", PRF, " ", SEED, " $(echo 0000", vm.toString(abi.encodePacked(hash)), " | sed s/0x//) | tr -d '\\n' | sed s/0x//");
        bytes memory out = vm.ffi(c);
        root = bytes16(out);
        sig = new bytes(out.length - 16);
        for (uint256 i = 0; i < sig.length; i++) sig[i] = out[i + 16];
    }

    function send(bool fast) internal {
        if (FACTORY.code.length == 0) {
            vm.skip(true, "no fork: needs --ffi --fork-url <an Alchemy URL, Ethereum or Base>");
            return;
        }
        (bytes16 root,) = sign(fast, bytes32(0));
        bytes16 seed = bytes16(vm.parseBytes(string.concat("0x", SEED)));
        SlhSafeFactory f = new SlhSafeFactory();
        address saidOwner = f.ownerOf(seed, root, fast);
        address saidSafe = f.safeOf(seed, root, fast, 0);
        (address o, address s) = f.make(seed, root, fast, 0);
        assertEq(o, saidOwner);
        assertEq(s, saidSafe);
        (, address s1) = f.make(seed, root, fast, 1);          // a second Safe, the same owner contract
        assertEq(s1, f.safeOf(seed, root, fast, 1));
        (address o0, address s0) = f.make(seed, root, fast, 0);       // made already: the same answer, no revert (F8)
        assertEq(o0, o);
        assertEq(s0, s);
        // someone makes Safe 2 first through Safe's own factory: make still answers with it (F8)
        address s2 = IFactory(FACTORY).createProxyWithNonce(SAFE_L2, f.initializer(o), 2);
        (, address m2) = f.make(seed, root, fast, 2);
        assertEq(m2, s2);
        assertEq(m2, f.safeOf(seed, root, fast, 2));
        SlhSigner owner = SlhSigner(o);
        ISafe safe = ISafe(s);
        vm.deal(address(safe), 1 ether);
        address to = address(0xBEEF);
        uint256 had = to.balance;
        bytes32 h = safe.getTransactionHash(to, 0.25 ether, "", 0, 0, 0, 0, address(0), address(0), 0);
        (, bytes memory sig) = sign(fast, h);
        // a contract owner's signature: the owner, where its bytes start (65), type 0, then the bytes
        bytes memory sigs = abi.encodePacked(uint256(uint160(address(owner))), uint256(65), uint8(0), sig.length, sig);
        bytes memory call = abi.encodeCall(ISafe.execTransaction, (to, 0.25 ether, "", 0, 0, 0, 0, address(0), payable(0), sigs));
        uint256 zeros;
        for (uint256 i = 0; i < call.length; i++) if (call[i] == 0) zeros++;
        uint256 g = gasleft();
        (bool ok,) = address(safe).call(call);
        g -= gasleft();
        assertTrue(ok);
        assertEq(to.balance - had, 0.25 ether);
        uint256 data = zeros * 4 + (call.length - zeros) * 16;
        uint256 floor = 21000 + (zeros + (call.length - zeros) * 4) * 10;
        uint256 total = 21000 + data + g;
        console.log(fast ? "128f" : "128s", "run", g);
        console.log("  whole transaction", total > floor ? total : floor);
        // The same signature can't be used again: the Safe's nonce moved on, so the hash is another one,
        // the owner contract says no, and the Safe stops with GS024 ("invalid contract signature").
        vm.expectRevert(bytes("GS024"));
        safe.execTransaction(to, 0.25 ether, "", 0, 0, 0, 0, address(0), payable(0), sigs);
        // A fresh signature for the next send, one bit wrong: the same refusal. Right: it sends.
        (, bytes memory sig1) = sign(fast, safe.getTransactionHash(to, 0.25 ether, "", 0, 0, 0, 0, address(0), address(0), 1));
        sig1[sig1.length / 2] ^= 0x01;
        vm.expectRevert(bytes("GS024"));
        safe.execTransaction(to, 0.25 ether, "", 0, 0, 0, 0, address(0), payable(0),
            abi.encodePacked(uint256(uint160(address(owner))), uint256(65), uint8(0), sig1.length, sig1));
        sig1[sig1.length / 2] ^= 0x01;
        // signed for 0.25 ETH, sent as 0.5: refused
        vm.expectRevert(bytes("GS024"));
        safe.execTransaction(to, 0.5 ether, "", 0, 0, 0, 0, address(0), payable(0),
            abi.encodePacked(uint256(uint160(address(owner))), uint256(65), uint8(0), sig1.length, sig1));
        assertTrue(safe.execTransaction(to, 0.25 ether, "", 0, 0, 0, 0, address(0), payable(0),
            abi.encodePacked(uint256(uint160(address(owner))), uint256(65), uint8(0), sig1.length, sig1)));
        assertEq(to.balance - had, 0.5 ether);
    }

    function test_small() public { send(false); }
    function test_fast() public { send(true); }
}
