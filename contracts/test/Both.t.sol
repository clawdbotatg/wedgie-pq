// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test, console} from "forge-std/Test.sol";
import {SlhSigner} from "../src/SlhSigner.sol";
import {BothSigner} from "../src/BothSigner.sol";
import {SlhSafeFactory} from "../src/SlhSafeFactory.sol";
import {BothSafeFactory} from "../src/BothSafeFactory.sol";

/// A signer that answers as told. how: 0 yes to (hash, sig) it was made with, no to anything else.
/// 1 reverts. 2 the wrong answer. 5 the legacy form's answer. 6 reverts, and the revert's bytes are a yes.
contract FakeSigner {
    bytes32 immutable want;
    bytes32 immutable wantSig;
    uint256 immutable how;

    constructor(bytes32 hash, bytes memory sig, uint256 how_) {
        want = hash;
        wantSig = keccak256(sig);
        how = how_;
    }

    function isValidSignature(bytes32 hash, bytes calldata sig) external view returns (bytes4) {
        if (how == 1) revert("no");
        bytes32 word = bytes32(bytes4(0x1626ba7e));
        if (how == 2) word = bytes32(uint256(1));
        if (how == 5) word = bytes32(bytes4(0x20c13b0b));
        if (how == 0 && (hash != want || keccak256(sig) != wantSig)) word = bytes32(bytes4(0xffffffff));
        uint256 h = how;
        assembly {
            mstore(0, word)
            if eq(h, 6) { revert(0, 32) }
            return(0, 32)
        }
    }
}

/// The same, for the two answers a plain return can't give: 4 bytes, and 64.
contract OddSigner {
    uint256 immutable n;
    constructor(uint256 n_) { n = n_; }
    fallback() external {
        uint256 len = n;
        assembly {
            mstore(0, shl(224, 0x1626ba7e))
            mstore(32, 0)
            return(0, len)
        }
    }
}

/// BothSigner alone, with stand-in signers: it says yes only when both do, each for its own hash.
contract BothSignerTest is Test {
    bytes32 constant H = keccak256("a Safe transaction");
    bytes constant A = hex"aa01";
    bytes constant B = hex"bb0203";
    bytes4 constant MAGIC = 0x1626ba7e;

    /// Where a BothSigner made next by this test will be: its SLH-DSA signer has to know before.
    function next() internal view returns (address) {
        return vm.computeCreateAddress(address(this), vm.getNonce(address(this)) + 2);
    }

    function slhHashAt(address both, bytes32 hash) internal view returns (bytes32) {
        return keccak256(abi.encode(keccak256("wedgie-pq BothSigner v1"), block.chainid, both, hash));
    }

    function make(uint256 howCurve, uint256 howSlh) internal returns (BothSigner b) {
        address at = next();
        FakeSigner c = new FakeSigner(H, A, howCurve);
        FakeSigner s = new FakeSigner(slhHashAt(at, H), B, howSlh);
        b = new BothSigner(address(c), address(s));
        assertEq(address(b), at);
    }

    function test_both_yes() public {
        BothSigner b = make(0, 0);
        assertEq(b.slhHash(H), slhHashAt(address(b), H));
        assertTrue(b.verify(H, abi.encode(A, B)));
        assertEq(b.isValidSignature(H, abi.encode(A, B)), MAGIC);
    }

    function test_legacy_form() public {
        bytes memory data = "the bytes a Safe 1.4.1 hands over";
        address at = next();
        FakeSigner c = new FakeSigner(keccak256(data), A, 0);
        FakeSigner s = new FakeSigner(slhHashAt(at, keccak256(data)), B, 0);
        BothSigner b = new BothSigner(address(c), address(s));
        assertEq(b.isValidSignature(data, abi.encode(A, B)), bytes4(0x20c13b0b));
        assertEq(b.isValidSignature(bytes("other bytes"), abi.encode(A, B)), bytes4(0xffffffff));
    }

    function test_one_alone_is_no() public {
        BothSigner b = make(0, 0);
        assertFalse(b.verify(H, abi.encode(A, hex"00")));          // the curve key alone
        assertFalse(b.verify(H, abi.encode(hex"00", B)));          // the SLH-DSA key alone
        assertFalse(b.verify(H, abi.encode(B, A)));                // swapped
        assertFalse(b.verify(H, abi.encode(A, A)));
        assertFalse(b.verify(H, abi.encode(hex"", hex"")));
        assertFalse(b.verify(keccak256("another"), abi.encode(A, B)));
        assertEq(b.isValidSignature(H, abi.encode(A, hex"00")), bytes4(0xffffffff));
    }

    /// The SLH-DSA key is asked about slhHash(hash), never the hash itself: a signature it made over the raw
    /// hash (for an SlhSigner-only Safe, say) is no approval here.
    function test_slh_signs_the_tied_hash() public {
        FakeSigner c = new FakeSigner(H, A, 0);
        FakeSigner s = new FakeSigner(H, B, 0);                    // would say yes to the raw hash
        BothSigner b = new BothSigner(address(c), address(s));
        assertFalse(b.verify(H, abi.encode(A, B)));
    }

    function test_tied_to_the_chain_and_the_contract() public {
        BothSigner b = make(0, 0);
        BothSigner b2 = make(0, 0);
        assertTrue(b.slhHash(H) != b2.slhHash(H));
        bytes32 here = b.slhHash(H);
        vm.chainId(block.chainid + 1);
        assertTrue(b.slhHash(H) != here);
        assertFalse(b.verify(H, abi.encode(A, B)));                // the SLH-DSA half was for the other chain
    }

    function test_a_signer_that_reverts_or_answers_wrong() public {
        uint256[4] memory hows = [uint256(1), 2, 5, 6];
        for (uint256 i = 0; i < 4; i++) {
            uint256 how = hows[i];
            assertFalse(make(how, 0).verify(H, abi.encode(A, B)));
            assertFalse(make(0, how).verify(H, abi.encode(A, B)));
        }
    }

    function test_a_signer_with_no_code_or_an_odd_answer() public {
        FakeSigner c = new FakeSigner(H, A, 0);
        assertFalse(new BothSigner(address(c), address(0xDEAD)).verify(H, abi.encode(A, B)));
        assertFalse(new BothSigner(address(0xDEAD), address(c)).verify(H, abi.encode(A, B)));
        assertFalse(new BothSigner(address(0), address(0)).verify(H, abi.encode(A, B)));
        assertFalse(new BothSigner(address(1), address(2)).verify(H, abi.encode(A, B)));     // precompiles
        uint256[4] memory lens = [uint256(0), 4, 31, 64];
        for (uint256 i = 0; i < 4; i++) {
            address odd = address(new OddSigner(lens[i]));
            assertFalse(new BothSigner(odd, odd).verify(H, abi.encode(A, B)));
        }
        address fine = address(new OddSigner(32));                 // 32 bytes, the right word: a yes
        assertTrue(new BothSigner(fine, fine).verify(H, abi.encode(A, B)));
    }

    function test_bytes_that_are_not_two_strings_revert() public {
        BothSigner b = make(0, 0);
        vm.expectRevert();
        b.verify(H, hex"");
        vm.expectRevert();
        b.verify(H, A);
        vm.expectRevert();
        b.isValidSignature(H, abi.encode(uint256(64), uint256(1 << 200)));
    }
}

interface IFactory2 {
    function createProxyWithNonce(address singleton, bytes memory initializer, uint256 saltNonce) external returns (address);
}

interface ISafe2 {
    function getTransactionHash(address to, uint256 value, bytes calldata data, uint8 operation, uint256 safeTxGas,
        uint256 baseGas, uint256 gasPrice, address gasToken, address refundReceiver, uint256 nonce) external view returns (bytes32);
    function execTransaction(address to, uint256 value, bytes calldata data, uint8 operation, uint256 safeTxGas,
        uint256 baseGas, uint256 gasPrice, address gasToken, address payable refundReceiver, bytes memory signatures)
        external payable returns (bool);
    function getOwners() external view returns (address[] memory);
    function swapOwner(address prev, address old, address new_) external;
    function nonce() external view returns (uint256);
}

/// A real Safe 1.4.1 whose only owner needs both keys. The P-256 half is a WebAuthn message as a wedgie's
/// Safe Signer makes it, checked by Safe's own passkey signer. Needs a fork (it skips without one) and --ffi
/// for the C signer:
///   forge test --ffi --match-contract BothSafeTest --fork-url <an Alchemy URL, Ethereum or Base> -vv
contract BothSafeTest is Test {
    address constant FACTORY = 0x4e1DCf7AD4e460CfD30791CCC4F9c8a4f820ec67;
    address constant SAFE_L2 = 0x29fcB43b46531BcA003ddC8FCB67FFE91900C762;
    address constant DAIMO = 0xc2b78104907F722DABAc4C69f826a522B2754De4;
    address constant P256 = address(0x100);
    string constant HOST = "mkdir -p cache && { test cache/slhhost -nt ../mp/slh/slh.c || cc -O2 -DSLH_HOST -o cache/slhhost ../mp/slh/slh.c; }";
    string constant SK = "000102030405060708090a0b0c0d0e0f";
    string constant PRF = "101112131415161718191a1b1c1d1e1f";
    string constant SEED = "202122232425262728292a2b2c2d2e2f";
    string constant FIELDS = '"origin":"https://wedgie.dev"';
    uint256 constant KEY = 0xA11CE;                       // the P-256 key
    address constant TO = address(0xBEEF);

    function slh(bool fast, bytes32 hash) internal returns (bytes16 root, bytes memory sig) {
        string[] memory c = new string[](3);
        c[0] = "bash";
        c[1] = "-c";
        c[2] = string.concat(HOST, " && cache/slhhost ", fast ? "1 " : "0 ", SK, " ", PRF, " ", SEED, " $(echo 0000", vm.toString(abi.encodePacked(hash)), " | sed s/0x//) | tr -d '\\n' | sed s/0x//");
        bytes memory out = vm.ffi(c);
        // forge-lint: disable-next-line(unsafe-typecast)
        root = bytes16(out);
        sig = new bytes(out.length - 16);
        for (uint256 i = 0; i < sig.length; i++) sig[i] = out[i + 16];
    }

    /// The P-256 half: abi.encode(authenticatorData, clientDataFields, r, s) over the WebAuthn message whose
    /// challenge is the hash.
    function curve(uint256 key, bytes32 hash) internal returns (bytes memory) {
        bytes memory auth = abi.encodePacked(sha256("wedgie.dev"), hex"0500000000");
        bytes memory ch = bytes(vm.toBase64URL(abi.encodePacked(hash)));
        uint256 n = ch.length;
        while (n > 0 && ch[n - 1] == "=") n--;
        assembly { mstore(ch, n) }
        bytes memory cdj = abi.encodePacked('{"type":"webauthn.get","challenge":"', ch, '",', FIELDS, "}");
        (bytes32 r, bytes32 s) = vm.signP256(key, sha256(abi.encodePacked(auth, sha256(cdj))));
        return abi.encode(auth, FIELDS, uint256(r), uint256(s));
    }

    /// The chain's P-256 check: the precompile where this fork has it, Daimo's contract in its place where not.
    function p256() internal {
        (uint256 x, uint256 y) = vm.publicKeyP256(KEY);
        bytes32 h = sha256("p256");
        (bytes32 r, bytes32 s) = vm.signP256(KEY, h);
        (bool ok, bytes memory out) = P256.staticcall(abi.encode(h, r, s, x, y));
        if (ok && out.length == 32 && uint256(bytes32(out)) == 1) return;
        vm.etch(P256, DAIMO.code);
        (ok, out) = P256.staticcall(abi.encode(h, r, s, x, y));
        require(ok && out.length == 32 && uint256(bytes32(out)) == 1, "no P-256 check on this fork");
    }

    function packed(address owner, bytes memory sig) internal pure returns (bytes memory) {
        return abi.encodePacked(uint256(uint160(owner)), uint256(65), uint8(0), sig.length, sig);
    }

    function hashOf(ISafe2 safe, uint256 value, bytes memory data, address to) internal view returns (bytes32) {
        return safe.getTransactionHash(to, value, data, 0, 0, 0, 0, address(0), address(0), safe.nonce());
    }

    function exec(ISafe2 safe, address to, uint256 value, bytes memory data, bytes memory sigs) internal returns (bool) {
        return safe.execTransaction(to, value, data, 0, 0, 0, 0, address(0), payable(0), sigs);
    }

    function send(bool fast) internal {
        if (FACTORY.code.length == 0) {
            vm.skip(true, "no fork: needs --ffi --fork-url <an Alchemy URL, Ethereum or Base>");
            return;
        }
        p256();
        (uint256 x, uint256 y) = vm.publicKeyP256(KEY);
        (bytes16 root,) = slh(fast, bytes32(0));
        bytes16 seed = bytes16(vm.parseBytes(string.concat("0x", SEED)));
        BothSafeFactory f = new BothSafeFactory();
        address saidOwner = f.ownerOf(x, y, seed, root, fast);
        address saidSafe = f.safeOf(x, y, seed, root, fast, 0);
        assertEq(saidOwner.code.length, 0);
        (address o, address s) = f.make(x, y, seed, root, fast, 0);
        assertEq(o, saidOwner);
        assertEq(s, saidSafe);
        BothSigner owner = BothSigner(o);
        assertEq(owner.curve(), f.curveOf(x, y));
        assertEq(owner.slh(), f.slhOf(seed, root, fast));
        assertEq(SlhSigner(owner.slh()).pkRoot(), root);
        // no address depends on the factory: another copy of it says the same
        assertEq(new BothSafeFactory().safeOf(x, y, seed, root, fast, 0), s);
        (address o0, address s0) = f.make(x, y, seed, root, fast, 0);          // made already: the same, no revert
        assertEq(o0, o);
        assertEq(s0, s);
        (, address s1) = f.make(x, y, seed, root, fast, 1);
        assertEq(s1, f.safeOf(x, y, seed, root, fast, 1));
        address s2 = IFactory2(FACTORY).createProxyWithNonce(SAFE_L2, f.initializer(o), 2);     // someone else first
        (, address m2) = f.make(x, y, seed, root, fast, 2);
        assertEq(m2, s2);

        ISafe2 safe = ISafe2(s);
        assertEq(safe.getOwners().length, 1);
        assertEq(safe.getOwners()[0], o);
        vm.deal(s, 1 ether);
        uint256 had = TO.balance;
        bytes32 h = hashOf(safe, 0.25 ether, "", TO);
        bytes memory a = curve(KEY, h);
        (, bytes memory b) = slh(fast, owner.slhHash(h));
        (, bytes memory raw) = slh(fast, h);                       // the SLH-DSA key over the hash itself

        address slhAt = owner.slh();
        address curveAt = owner.curve();
        bytes memory other = curve(0xB0B, h);

        vm.expectRevert(bytes("GS024"));                           // the curve key alone
        exec(safe, TO, 0.25 ether, "", packed(o, abi.encode(a, hex"")));
        vm.expectRevert(bytes("GS024"));                           // the SLH-DSA key alone
        exec(safe, TO, 0.25 ether, "", packed(o, abi.encode(hex"", b)));
        vm.expectRevert(bytes("GS024"));                           // an SLH-DSA signature not tied to this owner
        exec(safe, TO, 0.25 ether, "", packed(o, abi.encode(a, raw)));
        vm.expectRevert(bytes("GS024"));                           // another curve key
        exec(safe, TO, 0.25 ether, "", packed(o, abi.encode(other, b)));
        vm.expectRevert();                                         // each half alone, as the whole signature
        exec(safe, TO, 0.25 ether, "", packed(o, a));
        vm.expectRevert();
        exec(safe, TO, 0.25 ether, "", packed(o, b));
        vm.expectRevert(bytes("GS026"));                           // each signer named as the owner: it isn't one
        exec(safe, TO, 0.25 ether, "", packed(slhAt, raw));
        vm.expectRevert(bytes("GS026"));
        exec(safe, TO, 0.25 ether, "", packed(curveAt, a));
        b[b.length / 2] ^= 0x01;
        vm.expectRevert(bytes("GS024"));                           // one bit wrong
        exec(safe, TO, 0.25 ether, "", packed(o, abi.encode(a, b)));
        b[b.length / 2] ^= 0x01;
        vm.expectRevert(bytes("GS024"));                           // signed for 0.25 ETH, sent as 0.5
        exec(safe, TO, 0.5 ether, "", packed(o, abi.encode(a, b)));
        assertEq(TO.balance, had);

        bytes memory sigs = packed(o, abi.encode(a, b));
        bytes memory call = abi.encodeCall(ISafe2.execTransaction, (TO, 0.25 ether, "", 0, 0, 0, 0, address(0), payable(0), sigs));
        uint256 zeros;
        for (uint256 i = 0; i < call.length; i++) if (call[i] == 0) zeros++;
        uint256 g = gasleft();
        (bool ok,) = s.call(call);
        g -= gasleft();
        assertTrue(ok);
        assertEq(TO.balance - had, 0.25 ether);
        console.log(fast ? "128f" : "128s", "run", g);
        console.log("  whole transaction", 21000 + zeros * 4 + (call.length - zeros) * 16 + g, "bytes", call.length);
        vm.expectRevert(bytes("GS024"));                           // again: the nonce moved on
        exec(safe, TO, 0.25 ether, "", sigs);
    }

    function test_small() public { send(false); }
    function test_fast() public { send(true); }

    /// What a wedgie signed: PQ Safe Signer 8 on a virtual RP2040 (wedgie-dev: node tools/pqchip.mjs --only-both
    /// --both-out test/wedgie.json), packed as wedgie.dev/pqsafe packs it. The real BothSigner takes those very
    /// bytes, on the chain it signed for and no other.
    function test_what_a_wedgie_signed() public {
        if (FACTORY.code.length == 0) {
            vm.skip(true, "no fork: needs --fork-url <an Alchemy URL, Ethereum or Base>");
            return;
        }
        string memory j = vm.readFile("test/wedgie.json");
        uint256 chain = vm.parseJsonUint(j, ".chainId");
        bytes32 hash = vm.parseJsonBytes32(j, ".hash");
        bytes memory sig = vm.parseJsonBytes(j, ".signature");
        p256();
        vm.chainId(chain);
        address o = new BothSafeFactory().ensure(uint256(vm.parseJsonBytes32(j, ".x")), uint256(vm.parseJsonBytes32(j, ".y")),
            bytes16(vm.parseJsonBytes(j, ".seed")), bytes16(vm.parseJsonBytes(j, ".root")), true);
        assertEq(o, vm.parseJsonAddress(j, ".owner"));             // the address the wedgie and the page worked out
        BothSigner both = BothSigner(o);
        assertEq(both.isValidSignature(hash, sig), bytes4(0x1626ba7e));
        assertEq(both.isValidSignature(hash ^ bytes32(uint256(1)), sig), bytes4(0xffffffff));
        vm.chainId(chain + 1);
        assertEq(both.isValidSignature(hash, sig), bytes4(0xffffffff));
    }

    /// A Safe that an SLH-DSA key owns alone (today's /pqsafe) swaps that owner for the one that needs both.
    /// Its address stays. After, the SLH-DSA key alone moves nothing.
    function test_an_slh_safe_moves_to_both() public {
        if (FACTORY.code.length == 0) {
            vm.skip(true, "no fork: needs --ffi --fork-url <an Alchemy URL, Ethereum or Base>");
            return;
        }
        p256();
        (uint256 x, uint256 y) = vm.publicKeyP256(KEY);
        (bytes16 root,) = slh(true, bytes32(0));
        bytes16 seed = bytes16(vm.parseBytes(string.concat("0x", SEED)));
        (address old, address s) = new SlhSafeFactory().make(seed, root, true, 0);
        ISafe2 safe = ISafe2(s);
        vm.deal(s, 1 ether);
        BothSafeFactory f = new BothSafeFactory();
        address both = f.ensure(x, y, seed, root, true);
        assertEq(both, f.ownerOf(x, y, seed, root, true));
        assertEq(f.ensure(x, y, seed, root, true), both);          // there already: no revert

        bytes memory swap = abi.encodeCall(ISafe2.swapOwner, (address(1), old, both));
        (, bytes memory sig) = slh(true, hashOf(safe, 0, swap, s));
        assertTrue(exec(safe, s, 0, swap, packed(old, sig)));
        assertEq(safe.getOwners().length, 1);
        assertEq(safe.getOwners()[0], both);

        bytes32 h = hashOf(safe, 0.25 ether, "", TO);
        (, bytes memory alone) = slh(true, h);
        vm.expectRevert(bytes("GS026"));                           // the old owner is no owner now
        exec(safe, TO, 0.25 ether, "", packed(old, alone));
        (, bytes memory b) = slh(true, BothSigner(both).slhHash(h));
        uint256 had = TO.balance;
        assertTrue(exec(safe, TO, 0.25 ether, "", packed(both, abi.encode(curve(KEY, h), b))));
        assertEq(TO.balance - had, 0.25 ether);
    }
}
