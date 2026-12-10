// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test, console} from "forge-std/Test.sol";
import {BothSigner} from "../src/BothSigner.sol";
import {LeanKey} from "../src/LeanKey.sol";
import {SphincsSafeFactory} from "../src/SphincsSafeFactory.sol";
import {LeanSafeFactory} from "../src/LeanSafeFactory.sol";
import {LeanSphincsCode} from "../src/LeanSphincsCode.sol";

interface IVerifier4 {
    function verify(bytes32 P, bytes32 root, bytes32 m0, bytes32 m1, bytes calldata sig) external view returns (bool);
}

/// A curve signer that says yes to one (hash, signature).
contract YesSigner4 {
    bytes32 immutable want;
    bytes32 immutable wantSig;

    constructor(bytes32 hash, bytes memory sig) {
        want = hash;
        wantSig = keccak256(sig);
    }

    function isValidSignature(bytes32 hash, bytes calldata sig) external view returns (bytes4) {
        return hash == want && keccak256(sig) == wantSig ? bytes4(0x1626ba7e) : bytes4(0xffffffff);
    }
}

/// What every leanSPHINCS test shares. Signatures come from the wedgie's own signer (mp/lsp/lsp.c, its host
/// build) through --ffi: every test here needs --ffi and cc, and skips, saying so, without them.
abstract contract SphincsBase is Test {
    uint256 constant SIG = 5646;
    // built to its own name, then moved: several test contracts may build it at once
    string constant HOST = "mkdir -p cache && { test cache/lsphost -nt ../mp/lsp/lsp.c || { cc -O2 -DLSP_HOST -o cache/lsphost.$$ ../mp/lsp/lsp.c && mv cache/lsphost.$$ cache/lsphost; }; }";

    function ffiOn() internal returns (bool) {
        string[] memory c = new string[](3);
        c[0] = "bash";
        c[1] = "-c";
        c[2] = string.concat(HOST, " && echo 01");
        try vm.ffi(c) returns (bytes memory out) {
            if (out.length == 1 && out[0] == 0x01) return true;
        } catch {}
        vm.skip(true, "needs --ffi and cc (the signer is mp/lsp/lsp.c)");
        return false;
    }

    /// A test key's seed. Made from a name: never a real key, and no 64 hex digits in this file.
    function seedOf(string memory name) internal pure returns (bytes32) {
        return keccak256(bytes(string.concat("wedgie-pq test seed: ", name)));
    }

    /// The wedgie's way (the 1,024 kept leaves, the steps): the key and its signature of hash. The message is
    /// the hash and four zero bytes, as LeanKey hands it to the verifier.
    function lsp(bytes32 seed, bytes32 hash) internal returns (bytes18 p, bytes18 root, bytes memory sig) {
        string[] memory c = new string[](3);
        c[0] = "bash";
        c[1] = "-c";
        c[2] = string.concat(HOST, " && cache/lsphost dev ", vm.toString(seed), " ", vm.toString(hash), "00000000 2>/dev/null | tr -d '\\n'");
        bytes memory out = vm.ffi(c);
        require(out.length == 36 + SIG, "lsphost");
        // forge-lint: disable-next-line(unsafe-typecast)
        p = bytes18(out);
        bytes32 w;
        assembly { w := mload(add(out, 50)) }
        // forge-lint: disable-next-line(unsafe-typecast)
        root = bytes18(w);
        sig = new bytes(SIG);
        for (uint256 i = 0; i < SIG; i++) sig[i] = out[i + 36];
    }

    function deploy(bytes memory init) internal returns (address a) {
        assembly { a := create(0, add(init, 32), mload(init)) }
    }

    function key(bytes18 p, bytes18 root, address v) internal returns (LeanKey) {
        return new LeanKey(p, root, v);
    }

    /// verifier.verify(...): did it run, and did it say yes.
    function ask(address v, bytes32 p, bytes32 root, bytes32 hash, bytes32 m1, bytes memory sig) internal view returns (bool ran, bool yes) {
        bytes memory out;
        (ran, out) = v.staticcall(abi.encodeCall(IVerifier4.verify, (p, root, hash, m1, sig)));
        yes = ran && out.length == 32 && uint256(bytes32(out)) == 1;
    }
}

/// ethereum/lean-sphincs's verifier and our LeanKey, alone: the wedgie's signatures through them. No fork needed.
contract SphincsTest is SphincsBase {
    bytes32 constant H = keccak256("a Safe transaction");

    /// The vendored bytes are the ones this repo's addresses were worked out from. Each pin in two halves: the
    /// commit hook takes 64 hex digits in a row for a key.
    function test_the_code_is_pinned() public {
        assertEq(keccak256(LeanSphincsCode.CODE), bytes32(abi.encodePacked(bytes16(0x19110b7acd1169636dc2102903f46a1f), bytes16(0xc8f9d0664323e01649dd6d7aa29b5d90))));
        assertEq(keccak256(type(LeanKey).creationCode), bytes32(abi.encodePacked(bytes16(0x1c075a1058e958cb585f4b15c9e0790e), bytes16(0xad530db33844deeaa09dc99653842d48))));
        assertEq(deploy(LeanSphincsCode.CODE).code.length, 11581);
    }

    function test_the_verifier_takes_the_wedgies_signature() public {
        if (!ffiOn()) return;
        address v = deploy(LeanSphincsCode.CODE);
        (bytes18 p, bytes18 root, bytes memory sig) = lsp(seedOf("one"), H);
        uint256 g = gasleft();
        (bool ran, bool yes) = ask(v, p, root, H, 0, sig);
        g -= gasleft();
        console.log("leanSPHINCS verify", g);
        assertTrue(ran && yes);
        (, yes) = ask(v, p, root, bytes32(uint256(H) ^ 1), 0, sig);         // another hash
        assertFalse(yes);
        (, yes) = ask(v, p, root, H, bytes32(uint256(1) << 224), sig);      // another last four bytes
        assertFalse(yes);
        for (uint256 b = 0; b < 144; b += 9) {                               // another key: any bit of either half
            (, yes) = ask(v, bytes18(uint144(p) ^ uint144(1 << b)), root, H, 0, sig);
            assertFalse(yes);
            (, yes) = ask(v, p, bytes18(uint144(root) ^ uint144(1 << b)), H, 0, sig);
            assertFalse(yes);
        }
        (, yes) = ask(v, bytes32(uint256(bytes32(p)) | 1), root, H, 0, sig);  // junk under a key's 18 bytes
        assertFalse(yes);
        (, yes) = ask(v, p, root, H, bytes32(uint256(1)), sig);              // junk under the message's last four
        assertFalse(yes);
        (bytes18 p2, bytes18 root2,) = lsp(seedOf("two"), H);                // another seed's key
        assertTrue(p2 != p && root2 != root);
        (, yes) = ask(v, p2, root2, H, 0, sig);
        assertFalse(yes);
    }

    /// One bit wrong anywhere is a no: every field of the signature, 283 places.
    function test_one_bit_wrong() public {
        if (!ffiOn()) return;
        address v = deploy(LeanSphincsCode.CODE);
        (bytes18 p, bytes18 root, bytes memory sig) = lsp(seedOf("one"), H);
        for (uint256 at = 0; at < SIG; at += 20) {
            sig[at] ^= bytes1(uint8(1 << (at % 8)));
            (, bool yes) = ask(v, p, root, H, 0, sig);
            assertFalse(yes);
            sig[at] ^= bytes1(uint8(1 << (at % 8)));
        }
        // the three counters and the last byte, which the stride can miss
        uint256[13] memory more = [uint256(3186), 3187, 3188, 3189, 3928, 3929, 3930, 3931, 4670, 4671, 4672, 4673, SIG - 1];
        for (uint256 i = 0; i < more.length; i++) {
            sig[more[i]] ^= 0x80;
            (, bool yes) = ask(v, p, root, H, 0, sig);
            assertFalse(yes);
            sig[more[i]] ^= 0x80;
        }
        (, bool good) = ask(v, p, root, H, 0, sig);
        assertTrue(good);
    }

    function test_wrong_length() public {
        if (!ffiOn()) return;
        address v = deploy(LeanSphincsCode.CODE);
        (bytes18 p, bytes18 root, bytes memory sig) = lsp(seedOf("one"), H);
        LeanKey k = key(p, root, v);
        uint256[9] memory lens = [uint256(0), 1, 18, SIG - 18, SIG - 1, SIG + 1, SIG + 18, 2 * SIG, 4660];
        for (uint256 i = 0; i < lens.length; i++) {
            bytes memory s = new bytes(lens[i]);
            for (uint256 j = 0; j < s.length; j++) s[j] = sig[j % SIG];
            (, bool yes) = ask(v, p, root, H, 0, s);
            assertFalse(yes);
            assertEq(k.isValidSignature(H, s), bytes4(0xffffffff));
            assertFalse(k.verify(H, s));
        }
    }

    /// Too little gas never gives a yes: the verifier, and the key's contract around it.
    function test_low_gas() public {
        if (!ffiOn()) return;
        address v = deploy(LeanSphincsCode.CODE);
        (bytes18 p, bytes18 root, bytes memory sig) = lsp(seedOf("one"), H);
        address k = address(key(p, root, v));
        bytes memory toV = abi.encodeCall(IVerifier4.verify, (p, root, H, 0, sig));
        bytes memory toK = abi.encodeWithSelector(0x1626ba7e, H, sig);
        uint256 need;
        for (uint256 gas_ = 2000; gas_ < 120000; gas_ += 173) {
            (bool ok, bytes memory out) = v.staticcall{gas: gas_}(toV);
            bool yes = ok && out.length == 32 && uint256(bytes32(out)) == 1;
            if (yes && need == 0) need = gas_;
            if (need == 0) assertFalse(ok && out.length != 0, "the verifier answered without the gas to check");
            (ok, out) = k.staticcall{gas: gas_}(toK);
            if (ok && out.length == 32 && bytes4(bytes32(out)) == 0x1626ba7e) assertTrue(gas_ >= need && need != 0, "a yes on less gas than a check costs");
        }
        assertTrue(need > 60000, "a check costs more than this");
        console.log("least gas for a yes, about", need);
    }

    function test_the_keys_contract() public {
        if (!ffiOn()) return;
        address v = deploy(LeanSphincsCode.CODE);
        (bytes18 p, bytes18 root, bytes memory sig) = lsp(seedOf("one"), H);
        LeanKey k = key(p, root, v);
        assertEq(k.P(), p);
        assertEq(k.root(), root);
        assertEq(k.verifier(), v);
        assertTrue(k.verify(H, sig));
        assertEq(k.isValidSignature(H, sig), bytes4(0x1626ba7e));
        assertEq(k.isValidSignature(bytes32(uint256(H) ^ 1), sig), bytes4(0xffffffff));
        // the older form: the bytes whose keccak256 was signed
        bytes memory data = "the bytes a Safe 1.4.1 hands over";
        (,, bytes memory sig2) = lsp(seedOf("one"), keccak256(data));
        assertEq(k.isValidSignature(data, sig2), bytes4(0x20c13b0b));
        assertEq(k.isValidSignature(data, sig), bytes4(0xffffffff));
        assertEq(k.isValidSignature(bytes("other bytes"), sig2), bytes4(0xffffffff));
        sig[SIG / 2] ^= 0x01;
        assertEq(k.isValidSignature(H, sig), bytes4(0xffffffff));
        sig[SIG / 2] ^= 0x01;
        // another key's contract, the same verifier: no
        (bytes18 p2, bytes18 root2,) = lsp(seedOf("two"), H);
        assertEq(key(p2, root2, v).isValidSignature(H, sig), bytes4(0xffffffff));
        assertEq(key(p, root2, v).isValidSignature(H, sig), bytes4(0xffffffff));
        assertEq(key(p2, root, v).isValidSignature(H, sig), bytes4(0xffffffff));
        // a verifier with no code: it reverts, never a yes
        LeanKey none = key(p, root, address(0xdead));
        vm.expectRevert();
        none.isValidSignature(H, sig);
        // it has nothing else: no way to send, to take ETH or to change
        (bool ok,) = address(k).call{value: 1}("");
        assertFalse(ok);
        (ok,) = address(k).call(abi.encodeWithSignature("verifyFrameAndApprove()"));
        assertFalse(ok);
    }

    /// BothSigner over the key's contract: the leanSPHINCS key signs the hash tied to the chain and the
    /// BothSigner, never the hash itself.
    function test_both_signer_over_the_keys_contract() public {
        if (!ffiOn()) return;
        address v = deploy(LeanSphincsCode.CODE);
        (bytes18 p, bytes18 root, bytes memory raw) = lsp(seedOf("one"), H);
        address k = address(key(p, root, v));
        bytes memory a = hex"aa01";
        BothSigner b = new BothSigner(address(new YesSigner4(H, a)), k);
        (,, bytes memory tied) = lsp(seedOf("one"), b.slhHash(H));
        assertTrue(b.verify(H, abi.encode(a, tied)));
        assertEq(b.isValidSignature(H, abi.encode(a, tied)), bytes4(0x1626ba7e));
        assertEq(b.isValidSignature(abi.encodePacked("a Safe transaction"), abi.encode(a, tied)), bytes4(0x20c13b0b));
        assertFalse(b.verify(H, abi.encode(a, raw)));                        // signed the hash itself
        assertFalse(b.verify(H, abi.encode(hex"aa02", tied)));               // the curve key says no
        assertFalse(b.verify(H, abi.encode(a, hex"")));                      // no second signature
        assertFalse(b.verify(bytes32(uint256(H) ^ 1), abi.encode(a, tied)));
        BothSigner other = new BothSigner(address(new YesSigner4(H, a)), k);  // the same keys, another BothSigner
        assertFalse(other.verify(H, abi.encode(a, tied)));
        // the second key's verifier has no code: a no, not a revert
        BothSigner broken = new BothSigner(address(new YesSigner4(H, a)), address(key(p, root, address(0xdead))));
        assertFalse(broken.verify(H, abi.encode(a, tied)));
        vm.chainId(block.chainid + 1);                                       // another chain
        assertFalse(b.verify(H, abi.encode(a, tied)));
    }
}

interface ISafe4 {
    function getTransactionHash(address to, uint256 value, bytes calldata data, uint8 operation, uint256 safeTxGas,
        uint256 baseGas, uint256 gasPrice, address gasToken, address refundReceiver, uint256 nonce) external view returns (bytes32);
    function execTransaction(address to, uint256 value, bytes calldata data, uint8 operation, uint256 safeTxGas,
        uint256 baseGas, uint256 gasPrice, address gasToken, address payable refundReceiver, bytes memory signatures)
        external payable returns (bool);
    function getOwners() external view returns (address[] memory);
    function swapOwner(address prev, address old, address new_) external;
    function nonce() external view returns (uint256);
    function getThreshold() external view returns (uint256);
    function getModulesPaginated(address start, uint256 pageSize) external view returns (address[] memory, address);
    function setup(address[] calldata owners, uint256 threshold, address to, bytes calldata data, address fallbackHandler,
        address paymentToken, uint256 payment, address payable paymentReceiver) external;
}

interface ICurveFactoryT4 {
    function getSigner(uint256 x, uint256 y, uint176 verifiers) external view returns (address);
}

interface IProxyFactory4 {
    function createProxyWithNonce(address singleton, bytes memory initializer, uint256 saltNonce) external returns (address);
}

/// A real Safe 1.4.1 owned by a leanSPHINCS key, with and without a P-256 key beside it. The P-256 half is a
/// WebAuthn message as a wedgie's Safe Signer makes it, checked by Safe's own passkey signer. Needs a fork (it
/// skips without one) and --ffi:
///   forge test --ffi --match-contract SphincsSafeTest --fork-url <an Alchemy URL, Ethereum or Base> -vv
contract SphincsSafeTest is SphincsBase {
    address constant FACTORY = 0x4e1DCf7AD4e460CfD30791CCC4F9c8a4f820ec67;
    address constant SAFE_L2 = 0x29fcB43b46531BcA003ddC8FCB67FFE91900C762;
    address constant DAIMO = 0xc2b78104907F722DABAc4C69f826a522B2754De4;
    address constant DEPLOYER = 0x4e59b44847b379578588920cA78FbF26c0B4956C;
    address constant P256 = address(0x100);
    string constant FIELDS = '"origin":"https://wedgie.dev"';
    uint256 constant KEY = 0xA11CE;                       // the P-256 key
    address constant TO = address(0xBEEF);

    address constant HANDLER = 0xfd0732Dc9E303f09fCEf3a7388Ad10A83459Ec99;
    address constant CURVE_FACTORY = 0x1d31F259eE307358a26dFb23EB365939E8641195;

    /// The Safe is what it should be, worked out here and not by the factory: Safe 1.4.1 (L2), this one owner,
    /// one signature needed, no module, the usual fallback handler, and at the address Safe's factory gives
    /// that setup and number.
    function plain(SphincsSafeFactory f, address s, address owner) internal view {
        ISafe4 safe = ISafe4(s);
        assertEq(address(uint160(uint256(vm.load(s, 0)))), SAFE_L2);
        assertEq(safe.getOwners().length, 1);
        assertEq(safe.getOwners()[0], owner);
        assertEq(safe.getThreshold(), 1);
        (address[] memory mods,) = safe.getModulesPaginated(address(1), 10);
        assertEq(mods.length, 0);
        // keccak256("fallback_manager.handler.address")
        assertEq(address(uint160(uint256(vm.load(s, 0x6c9a6c4a39284e37ed1cf53d337577d14212a4870fb976a4366c693b939918d5)))), HANDLER);
        address[] memory owners = new address[](1);
        owners[0] = owner;
        bytes memory init = abi.encodeCall(ISafe4.setup, (owners, 1, address(0), "", HANDLER, address(0), 0, payable(0)));
        assertEq(f.initializer(owner), init);
        assertEq(safe.nonce(), 0);
    }

    function on() internal returns (bool) {
        if (FACTORY.code.length == 0) {
            vm.skip(true, "no fork: needs --ffi --fork-url <an Alchemy URL, Ethereum or Base>");
            return false;
        }
        if (!ffiOn()) return false;
        p256();
        return true;
    }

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
        // Real Safes have no stand-in: on Ethereum and Base a missing check must fail here, not hide.
        // forge's own EVM has the check only with --evm-version osaka.
        require(block.chainid != 1 && block.chainid != 8453, "0x100 is not P-256 here: run with --evm-version osaka");
        vm.etch(P256, DAIMO.code);
        (ok, out) = P256.staticcall(abi.encode(h, r, s, x, y));
        require(ok && out.length == 32 && uint256(bytes32(out)) == 1, "no P-256 check on this fork");
    }

    /// A contract signature, as the Safe wants it: the owner, where the bytes start, 0, then the bytes.
    function packed(address owner, bytes memory sig) internal pure returns (bytes memory) {
        return abi.encodePacked(uint256(uint160(owner)), uint256(65), uint8(0), sig.length, sig);
    }

    function hashOf(ISafe4 safe, uint256 value, bytes memory data, address to) internal view returns (bytes32) {
        return safe.getTransactionHash(to, value, data, 0, 0, 0, 0, address(0), address(0), safe.nonce());
    }

    function exec(ISafe4 safe, address to, uint256 value, bytes memory data, bytes memory sigs) internal returns (bool) {
        return safe.execTransaction(to, value, data, 0, 0, 0, 0, address(0), payable(0), sigs);
    }

    /// Runs the send, says what it cost, and checks it can't run twice.
    function run(ISafe4 safe, bytes memory sigs, string memory what) internal {
        uint256 had = TO.balance;
        bytes memory call = abi.encodeCall(ISafe4.execTransaction, (TO, 0.25 ether, "", 0, 0, 0, 0, address(0), payable(0), sigs));
        uint256 zeros;
        for (uint256 i = 0; i < call.length; i++) if (call[i] == 0) zeros++;
        uint256 g = gasleft();
        (bool ok,) = address(safe).call(call);
        g -= gasleft();
        assertTrue(ok);
        assertEq(TO.balance - had, 0.25 ether);
        console.log(what, "run", g);
        // EIP-7623: a transaction pays at least 10 gas a zero byte and 40 a byte that isn't
        uint256 whole = 21000 + zeros * 4 + (call.length - zeros) * 16 + g;
        uint256 floor = 21000 + zeros * 10 + (call.length - zeros) * 40;
        console.log("  whole transaction", whole > floor ? whole : floor, "bytes", call.length);
        vm.expectRevert(bytes("GS024"));                           // again: the nonce moved on
        exec(safe, TO, 0.25 ether, "", sigs);
    }

    function test_both_keys() public {
        if (!on()) return;
        (uint256 x, uint256 y) = vm.publicKeyP256(KEY);
        bytes32 seed = seedOf("both");
        (bytes18 p, bytes18 root,) = lsp(seed, bytes32(0));
        SphincsSafeFactory f = new SphincsSafeFactory();
        address saidOwner = f.ownerOf(x, y, p, root);
        address saidSafe = f.safeOf(x, y, p, root, 0);
        address saidKey = f.keyOf(p, root);
        assertEq(saidOwner.code.length, 0);
        vm.expectEmit(address(f));
        emit SphincsSafeFactory.Made(x, p, saidOwner, saidSafe, y, root, 0);
        uint256 g = gasleft();
        (address o, address s) = f.make(x, y, p, root, 0);
        console.log("make: the first on a chain (it puts the verifier out too)", g - gasleft());
        assertEq(o, saidOwner);
        assertEq(s, saidSafe);
        plain(f, s, o);
        BothSigner owner = BothSigner(o);
        assertEq(owner.curve(), f.curveOf(x, y));
        // the P-256 signer is Safe's own, set to the chain's precompile and no other checker
        assertEq(owner.curve(), ICurveFactoryT4(CURVE_FACTORY).getSigner(x, y, uint176(0x100) << 160));
        assertEq(o.codehash, keccak256(address(new BothSigner(owner.curve(), saidKey)).code));
        assertEq(owner.slh(), saidKey);
        assertEq(LeanKey(saidKey).P(), p);
        assertEq(LeanKey(saidKey).root(), root);
        assertEq(LeanKey(saidKey).verifier(), f.verifier());
        assertEq(saidKey.codehash, keccak256(address(new LeanKey(p, root, f.verifier())).code));
        assertEq(keccak256(f.verifier().code), keccak256(deploy(LeanSphincsCode.CODE).code));
        // no address depends on the factory: another copy of it says the same
        SphincsSafeFactory f2 = new SphincsSafeFactory();
        assertEq(f2.safeOf(x, y, p, root, 0), s);
        assertEq(f2.verifier(), f.verifier());
        (address o0, address s0) = f2.make(x, y, p, root, 0);     // made already: the same, no revert
        assertEq(o0, o);
        assertEq(s0, s);
        g = gasleft();
        (, address s1) = f.make(x, y, p, root, 1);
        console.log("make: one more Safe of the same keys", g - gasleft());
        assertEq(s1, f.safeOf(x, y, p, root, 1));
        address s2 = IProxyFactory4(FACTORY).createProxyWithNonce(SAFE_L2, f.initializer(o), 2);     // someone else first
        (, address m2) = f.make(x, y, p, root, 2);
        assertEq(m2, s2);
        // another key, with the verifier there already
        (bytes18 pB, bytes18 rootB,) = lsp(seedOf("both, second"), bytes32(0));
        g = gasleft();
        f.make(x, y, pB, rootB, 0);
        console.log("make: another key, the verifier there already", g - gasleft());

        ISafe4 safe = ISafe4(s);
        assertEq(safe.getOwners().length, 1);
        assertEq(safe.getOwners()[0], o);
        vm.deal(s, 1 ether);
        uint256 had = TO.balance;
        bytes32 h = hashOf(safe, 0.25 ether, "", TO);
        bytes memory a = curve(KEY, h);
        (,, bytes memory b) = lsp(seed, owner.slhHash(h));
        (,, bytes memory raw) = lsp(seed, h);                      // the leanSPHINCS key over the hash itself
        (,, bytes memory otherKey) = lsp(seedOf("both, second"), owner.slhHash(h));
        bytes memory other = curve(0xB0B, h);

        vm.expectRevert(bytes("GS024"));                           // the curve key alone
        exec(safe, TO, 0.25 ether, "", packed(o, abi.encode(a, hex"")));
        vm.expectRevert(bytes("GS024"));                           // the leanSPHINCS key alone
        exec(safe, TO, 0.25 ether, "", packed(o, abi.encode(hex"", b)));
        vm.expectRevert(bytes("GS024"));                           // a leanSPHINCS signature not tied to this owner
        exec(safe, TO, 0.25 ether, "", packed(o, abi.encode(a, raw)));
        vm.expectRevert(bytes("GS024"));                           // another curve key
        exec(safe, TO, 0.25 ether, "", packed(o, abi.encode(other, b)));
        vm.expectRevert(bytes("GS024"));                           // another leanSPHINCS key
        exec(safe, TO, 0.25 ether, "", packed(o, abi.encode(a, otherKey)));
        vm.expectRevert();                                         // each half alone, as the whole signature
        exec(safe, TO, 0.25 ether, "", packed(o, a));
        vm.expectRevert();
        exec(safe, TO, 0.25 ether, "", packed(o, b));
        vm.expectRevert(bytes("GS026"));                           // each signer named as the owner: it isn't one
        exec(safe, TO, 0.25 ether, "", packed(saidKey, raw));
        address curveSigner = owner.curve();
        vm.expectRevert(bytes("GS026"));
        exec(safe, TO, 0.25 ether, "", packed(curveSigner, a));
        b[b.length / 2] ^= 0x01;
        vm.expectRevert(bytes("GS024"));                           // one bit wrong
        exec(safe, TO, 0.25 ether, "", packed(o, abi.encode(a, b)));
        b[b.length / 2] ^= 0x01;
        vm.expectRevert(bytes("GS024"));                           // signed for 0.25 ETH, sent as 0.5
        exec(safe, TO, 0.5 ether, "", packed(o, abi.encode(a, b)));
        assertEq(TO.balance, had);

        run(safe, packed(o, abi.encode(a, b)), "both keys:");
    }

    /// The leanSPHINCS key alone owns the Safe: it signs the Safe's own hash.
    function test_the_key_alone() public {
        if (!on()) return;
        bytes32 seed = seedOf("plain");
        (bytes18 p, bytes18 root,) = lsp(seed, bytes32(0));
        SphincsSafeFactory f = new SphincsSafeFactory();
        address saidSafe = f.plainSafeOf(p, root, 0);
        vm.expectEmit(address(f));
        emit SphincsSafeFactory.MadePlain(p, root, f.keyOf(p, root), saidSafe, 0);
        (address o, address s) = f.makePlain(p, root, 0);
        assertEq(o, f.keyOf(p, root));
        assertEq(s, saidSafe);
        plain(f, s, o);
        assertEq(LeanKey(o).P(), p);
        assertEq(LeanKey(o).root(), root);
        assertEq(LeanKey(o).verifier(), f.verifier());
        (address o0, address s0) = new SphincsSafeFactory().makePlain(p, root, 0);
        assertEq(o0, o);
        assertEq(s0, s);
        ISafe4 safe = ISafe4(s);
        assertEq(safe.getOwners().length, 1);
        assertEq(safe.getOwners()[0], o);
        vm.deal(s, 1 ether);
        bytes32 h = hashOf(safe, 0.25 ether, "", TO);
        (,, bytes memory sig) = lsp(seed, h);
        (,, bytes memory otherKey) = lsp(seedOf("plain, second"), h);
        vm.expectRevert(bytes("GS024"));                           // another key
        exec(safe, TO, 0.25 ether, "", packed(o, otherKey));
        sig[100] ^= 0x10;
        vm.expectRevert(bytes("GS024"));                           // one bit wrong
        exec(safe, TO, 0.25 ether, "", packed(o, sig));
        sig[100] ^= 0x10;
        vm.expectRevert(bytes("GS024"));                           // signed for 0.25 ETH, sent as 0.5
        exec(safe, TO, 0.5 ether, "", packed(o, sig));
        // the same key's Safe number 1 has another address: the signature is no good there
        (, address s1) = f.makePlain(p, root, 1);
        vm.deal(s1, 1 ether);
        vm.expectRevert(bytes("GS024"));
        exec(ISafe4(s1), TO, 0.25 ether, "", packed(o, sig));
        run(safe, packed(o, sig), "the key alone:");
    }

    /// The other way to the same owner: a Safe a leanSPHINCS key owns alone adds the P-256 key beside it.
    function test_a_key_alone_safe_moves_to_both() public {
        if (!on()) return;
        (uint256 x, uint256 y) = vm.publicKeyP256(KEY);
        bytes32 seed = seedOf("move");
        (bytes18 p, bytes18 root,) = lsp(seed, bytes32(0));
        SphincsSafeFactory f = new SphincsSafeFactory();
        (address old, address s) = f.makePlain(p, root, 0);
        address both = f.ensure(x, y, p, root);
        ISafe4 safe = ISafe4(s);
        vm.deal(s, 1 ether);
        // Never swapOwner: the new owner is added, then IT signs the old one off. A new owner that can't sign
        // (a wrong key in its contract) then can't lock the Safe (a review, 12-10).
        bytes memory add = abi.encodeWithSignature("addOwnerWithThreshold(address,uint256)", both, 1);
        (,, bytes memory sig) = lsp(seed, hashOf(safe, 0, add, s));
        assertTrue(exec(safe, s, 0, add, packed(old, sig)));
        assertEq(safe.getOwners()[0], both);
        bytes memory rm = abi.encodeWithSignature("removeOwner(address,address,uint256)", both, old, 1);
        bytes32 hr = hashOf(safe, 0, rm, s);
        (,, bytes memory pq) = lsp(seed, BothSigner(both).slhHash(hr));
        assertTrue(exec(safe, s, 0, rm, packed(both, abi.encode(curve(KEY, hr), pq))));
        assertEq(safe.getOwners().length, 1);
        assertEq(safe.getOwners()[0], both);
        bytes32 h = hashOf(safe, 0.25 ether, "", TO);
        (,, bytes memory alone) = lsp(seed, h);
        vm.expectRevert(bytes("GS026"));
        exec(safe, TO, 0.25 ether, "", packed(old, alone));
        bytes memory a = curve(KEY, h);
        vm.expectRevert(bytes("GS024"));                           // the same signature, handed to the new owner
        exec(safe, TO, 0.25 ether, "", packed(both, abi.encode(a, alone)));
        (,, bytes memory b) = lsp(seed, BothSigner(both).slhHash(h));
        run(safe, packed(both, abi.encode(a, b)), "after adding the P-256 key:");
    }
}
