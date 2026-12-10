// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

// Fork checks of what the review of 2026-12-10 said (MYTHOS-12-10.md). Needs --ffi --evm-version osaka --fork-url <Alchemy>.
import {console, Vm} from "forge-std/Test.sol";
import {BothSigner} from "../src/BothSigner.sol";
import {SphincsSafeFactory} from "../src/SphincsSafeFactory.sol";
import {SphincsSafeTest, ISafe4, IProxyFactory4} from "./Sphincs.t.sol";

interface I1271 { function isValidSignature(bytes32, bytes calldata) external view returns (bytes4); }
interface IHandlerA { function getMessageHashForSafe(address safe, bytes memory message) external view returns (bytes32); }

contract AuditFork is SphincsSafeTest {
    /// Safe 1.3.0: is a signed message tied to the Safe?
    function test_safe_130_message_not_tied_to_the_safe() public {
        if (!on()) return;
        address L2_130 = 0x3E5c63644E683549055b9Be8653de26E0B4CD36E;
        address FACTORY_130 = 0xa6B71E26C5e0845f74c812102Ca7114b6a896AB2;
        address HANDLER_130 = 0xf48f2B2d2a534e402487b3ee7C18c33Aec0Fe5e4;
        require(L2_130.code.length != 0 && FACTORY_130.code.length != 0 && HANDLER_130.code.length != 0, "1.3.0 not here");
        (uint256 x, uint256 y) = vm.publicKeyP256(KEY);
        bytes32 seed = seedOf("130");
        (bytes18 p, bytes18 root,) = lsp(seed, bytes32(0));
        address o = new SphincsSafeFactory().ensure(x, y, p, root);
        address[] memory owners = new address[](1);
        owners[0] = o;
        bytes memory init = abi.encodeCall(ISafe4.setup, (owners, 1, address(0), "", HANDLER_130, address(0), 0, payable(0)));
        address s1 = IProxyFactory4(FACTORY_130).createProxyWithNonce(L2_130, init, 1);
        address s2 = IProxyFactory4(FACTORY_130).createProxyWithNonce(L2_130, init, 2);
        bytes32 app = keccak256("an order");
        bytes32 asked = keccak256(abi.encode(app));
        bytes memory a = curve(KEY, asked);
        (,, bytes memory b) = lsp(seed, BothSigner(o).slhHash(asked));
        bytes memory sig = packed(o, abi.encode(a, b));
        bytes4 r1; bytes4 r2;
        try I1271(s1).isValidSignature(app, sig) returns (bytes4 r) { r1 = r; } catch {}
        try I1271(s2).isValidSignature(app, sig) returns (bytes4 r) { r2 = r; } catch {}
        console.log("1.3.0 Safe 1 accepts the raw-message signature:", r1 == 0x1626ba7e);
        console.log("1.3.0 Safe 2 accepts the SAME bytes:", r2 == 0x1626ba7e);
        assertEq(r1, bytes4(0x1626ba7e));
        assertEq(r2, bytes4(0x1626ba7e), "Safe 1.3.0 ties a signed message to its Safe after all");
    }

    /// Safe 1.4.1 (the factory's): a signed message needs both keys and is tied to its Safe.
    function test_141_message_needs_both_and_is_tied() public {
        if (!on()) return;
        (uint256 x, uint256 y) = vm.publicKeyP256(KEY);
        bytes32 seed = seedOf("141");
        (bytes18 p, bytes18 root,) = lsp(seed, bytes32(0));
        SphincsSafeFactory f = new SphincsSafeFactory();
        (address o, address s0) = f.make(x, y, p, root, 0);
        (, address s1) = f.make(x, y, p, root, 1);
        bytes32 d = keccak256("an order");
        bytes32 mh = IHandlerA(HANDLER).getMessageHashForSafe(s0, abi.encode(d));
        bytes memory a = curve(KEY, mh);
        (,, bytes memory b) = lsp(seed, BothSigner(o).slhHash(mh));
        (,, bytes memory raw) = lsp(seed, mh);
        assertEq(I1271(s0).isValidSignature(d, packed(o, abi.encode(a, b))), bytes4(0x1626ba7e));
        vm.expectRevert(); I1271(s1).isValidSignature(d, packed(o, abi.encode(a, b)));      // the sibling Safe
        vm.expectRevert(); I1271(s0).isValidSignature(d, packed(o, abi.encode(a, hex"")));  // P-256 alone
        vm.expectRevert(); I1271(s0).isValidSignature(d, packed(o, abi.encode(a, raw)));    // PQ not tied
        vm.expectRevert(); I1271(s0).isValidSignature(d, packed(o, abi.encode(hex"", b)));  // PQ alone
        vm.expectRevert(); I1271(s0).isValidSignature(d, "");
        // a message signature is not a transaction signature
        vm.deal(s0, 1 ether);
        vm.expectRevert(bytes("GS024")); exec(ISafe4(s0), TO, 0.25 ether, "", packed(o, abi.encode(a, b)));
        // the pre-approved branch (v = 1) with the owner's address: nobody is the owner
        vm.expectRevert(bytes("GS025")); exec(ISafe4(s0), TO, 0.25 ether, "", abi.encodePacked(uint256(uint160(o)), uint256(0), uint8(1)));
    }

    /// The whole send on every gas amount: all or nothing, the nonce never burned.
    function test_low_gas_whole_send() public {
        if (!on()) return;
        (uint256 x, uint256 y) = vm.publicKeyP256(KEY);
        bytes32 seed = seedOf("gas");
        (bytes18 p, bytes18 root,) = lsp(seed, bytes32(0));
        (address o, address s) = new SphincsSafeFactory().make(x, y, p, root, 0);
        vm.deal(s, 1 ether);
        ISafe4 safe = ISafe4(s);
        bytes32 h = hashOf(safe, 0.25 ether, "", TO);
        (,, bytes memory b) = lsp(seed, BothSigner(o).slhHash(h));
        bytes memory call_ = abi.encodeCall(ISafe4.execTransaction, (TO, 0.25 ether, "", 0, 0, 0, 0, address(0), payable(0), packed(o, abi.encode(curve(KEY, h), b))));
        uint256 need;
        uint256 snap = vm.snapshotState();
        for (uint256 g = 60_000; g < 900_000; g += 2_377) {
            vm.revertToState(snap);
            uint256 had = TO.balance;
            (bool ok,) = s.call{gas: g}(call_);
            if (ok) { assertEq(TO.balance - had, 0.25 ether); assertEq(safe.nonce(), 1); if (need == 0) need = g; }
            else { assertEq(TO.balance, had); assertEq(safe.nonce(), 0); }
        }
        console.log("least gas for the send (execution only), about", need);
    }

    /// A stranger's make() with the victim's x and public seed gives the victim's two topics on another Safe.
    function test_decoy_shares_topics() public {
        if (!on()) return;
        (uint256 x, uint256 y) = vm.publicKeyP256(KEY);
        (bytes18 p, bytes18 root,) = lsp(seedOf("victim"), bytes32(0));
        SphincsSafeFactory f = new SphincsSafeFactory();
        (, address real) = f.make(x, y, p, root, 0);
        vm.recordLogs();
        (, address decoy) = f.make(x, y, p, bytes18(keccak256("stranger")), 0);
        Vm.Log[] memory l = vm.getRecordedLogs();
        Vm.Log memory m = l[l.length - 1];
        assertEq(m.emitter, address(f));
        assertEq(m.topics[1], bytes32(x));
        assertEq(m.topics[2], bytes32(p));
        assertTrue(decoy != real && decoy.code.length != 0);
    }
}
