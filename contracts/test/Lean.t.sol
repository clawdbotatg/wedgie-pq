// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test, console} from "forge-std/Test.sol";
import {BothSigner} from "../src/BothSigner.sol";
import {SlhSafeFactory} from "../src/SlhSafeFactory.sol";
import {LeanSafeFactory} from "../src/LeanSafeFactory.sol";
import {LeanSphincsFCode} from "../src/LeanSphincsFCode.sol";
import {SphincsOwnerAccountCode} from "../src/SphincsOwnerAccountCode.sol";

interface IVerifier {
    function verify(bytes32 pkSeed, bytes32 pkRoot, bytes32 message, bytes calldata sig) external view returns (bool);
}

interface IKey {
    function isValidSignature(bytes32 hash, bytes calldata sig) external view returns (bytes4);
    function isValidSignature(bytes calldata data, bytes calldata sig) external view returns (bytes4);
    function pkSeed() external view returns (bytes32);
    function pkRoot() external view returns (bytes32);
    function verifier() external view returns (address);
    function frameModule() external view returns (address);
}

/// A curve signer that says yes to one (hash, signature).
contract YesSigner {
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

/// What every leanSphincs-f test shares. Signatures come from the wedgie's own signer (mp/lsf/lsf.c, its host
/// build) through --ffi: every test here needs --ffi and cc, and skips, saying so, without them.
abstract contract LeanBase is Test {
    uint256 constant SIG = 4660;
    // built to its own name, then moved: several test contracts may build it at once
    string constant HOST = "mkdir -p cache && { test cache/lsfhost -nt ../mp/lsf/lsf.c || { cc -O2 -DLSF_HOST -o cache/lsfhost.$$ ../mp/lsf/lsf.c && mv cache/lsfhost.$$ cache/lsfhost; }; }";

    function ffiOn() internal returns (bool) {
        string[] memory c = new string[](3);
        c[0] = "bash";
        c[1] = "-c";
        c[2] = string.concat(HOST, " && echo 01");
        try vm.ffi(c) returns (bytes memory out) {
            if (out.length == 1 && out[0] == 0x01) return true;
        } catch {}
        vm.skip(true, "needs --ffi and cc (the signer is mp/lsf/lsf.c)");
        return false;
    }

    /// A test key's seed. Made from a name: never a real key, and no 64 hex digits in this file.
    function seedOf(string memory name) internal pure returns (bytes32) {
        return keccak256(bytes(string.concat("wedgie-pq test seed: ", name)));
    }

    /// The wedgie's way (a subtree of 2^13, the kept nodes, the steps): the key and its signature of hash.
    function lsf(bytes32 seed, bytes32 hash) internal returns (bytes16 p, bytes16 root, bytes memory sig) {
        string[] memory c = new string[](3);
        c[0] = "bash";
        c[1] = "-c";
        c[2] = string.concat(HOST, " && cache/lsfhost dev ", vm.toString(seed), " ", vm.toString(hash), " 2>/dev/null | tr -d '\\n'");
        bytes memory out = vm.ffi(c);
        require(out.length == 32 + SIG, "lsfhost");
        // forge-lint: disable-next-line(unsafe-typecast)
        p = bytes16(out);
        bytes32 w;
        assembly { w := mload(add(out, 48)) }
        // forge-lint: disable-next-line(unsafe-typecast)
        root = bytes16(w);
        sig = new bytes(SIG);
        for (uint256 i = 0; i < SIG; i++) sig[i] = out[i + 32];
    }

    function deploy(bytes memory init) internal returns (address a) {
        assembly { a := create(0, add(init, 32), mload(init)) }
    }

    /// verifier.verify(...): did it run, and did it say yes.
    function ask(address v, bytes32 p, bytes32 root, bytes32 hash, bytes memory sig) internal view returns (bool ran, bool yes) {
        bytes memory out;
        (ran, out) = v.staticcall(abi.encodeCall(IVerifier.verify, (p, root, hash, sig)));
        yes = ran && out.length == 32 && uint256(bytes32(out)) == 1;
    }
}

/// SPHINCS-'s own contracts, alone: their bytes, and the wedgie's signatures through them. No fork needed.
contract LeanTest is LeanBase {
    bytes32 constant H = keccak256("a Safe transaction");

    /// The vendored bytes are the ones this repo's addresses were worked out from. Each pin in two halves: the
    /// commit hook takes 64 hex digits in a row for a key.
    function test_the_vendored_code_is_pinned() public {
        assertEq(keccak256(LeanSphincsFCode.CODE), bytes32(abi.encodePacked(bytes16(0x2e4247811b75f767fda3670861a7d186), bytes16(0xc506df3c95bba1cf415fd3f5d49089aa))));
        assertEq(keccak256(SphincsOwnerAccountCode.CODE), bytes32(abi.encodePacked(bytes16(0x3f421fd41c580e4425810ddf80654b00), bytes16(0xeaa3bcd7de47a183899683b290f8694c))));
        address v = deploy(LeanSphincsFCode.CODE);
        assertEq(v.code.length, 3754);
        assertEq(v.codehash, bytes32(abi.encodePacked(bytes16(0xcc8503b4a1c95b25ac055d3fd64b1b3b), bytes16(0x6ca4cb76d3bc8e1fffae1ac0e7ce529d))));
    }

    /// The verifier's code is SPHINCS-'s own deployment on Sepolia, every byte.
    ///   SEPOLIA_RPC_URL=<an Alchemy Sepolia URL> forge test --match-test byte_for_byte      (no --fork-url)
    function test_the_verifier_is_byte_for_byte_theirs() public {
        string memory rpc = vm.envOr("SEPOLIA_RPC_URL", string(""));
        if (bytes(rpc).length == 0) {
            vm.skip(true, "set SEPOLIA_RPC_URL (an Alchemy Sepolia URL)");
            return;
        }
        if (block.chainid != 31337) {
            vm.skip(true, "run it without --fork-url (forge can't go from a Base fork to Sepolia)");
            return;
        }
        bytes memory ours = deploy(LeanSphincsFCode.CODE).code;
        vm.createSelectFork(rpc);
        assertEq(block.chainid, 11155111);
        bytes memory theirs = address(0xd75974064757B7C3C7988AbD38B3D722E0d8011B).code;
        assertEq(theirs.length, 3754);
        assertEq(keccak256(ours), keccak256(theirs));
        assertEq(ours, theirs);
    }

    function test_the_verifier_takes_the_wedgies_signature() public {
        if (!ffiOn()) return;
        address v = deploy(LeanSphincsFCode.CODE);
        (bytes16 p, bytes16 root, bytes memory sig) = lsf(seedOf("one"), H);
        uint256 g = gasleft();
        (bool ran, bool yes) = ask(v, p, root, H, sig);
        g -= gasleft();
        console.log("leanSphincs-f verify", g);
        assertTrue(ran && yes);
        (, yes) = ask(v, p, root, bytes32(uint256(H) ^ 1), sig);            // another hash
        assertFalse(yes);
        for (uint256 b = 0; b < 128; b += 9) {                               // another key: any bit of either half
            (, yes) = ask(v, bytes16(uint128(p) ^ uint128(1 << b)), root, H, sig);
            assertFalse(yes);
            (, yes) = ask(v, p, bytes16(uint128(root) ^ uint128(1 << b)), H, sig);
            assertFalse(yes);
        }
        (ran, yes) = ask(v, bytes32(uint256(bytes32(p)) | 1), root, H, sig);  // junk under a key's 16 bytes
        assertFalse(ran || yes);
        (bytes16 p2, bytes16 root2,) = lsf(seedOf("two"), H);                // another seed's key
        assertTrue(p2 != p && root2 != root);
        (, yes) = ask(v, p2, root2, H, sig);
        assertFalse(yes);
    }

    /// One bit wrong anywhere is a no: every field of the signature, 233 places.
    function test_one_bit_wrong() public {
        if (!ffiOn()) return;
        address v = deploy(LeanSphincsFCode.CODE);
        (bytes16 p, bytes16 root, bytes memory sig) = lsf(seedOf("one"), H);
        for (uint256 at = 0; at < SIG; at += 20) {
            sig[at] ^= bytes1(uint8(1 << (at % 8)));
            (, bool yes) = ask(v, p, root, H, sig);
            assertFalse(yes);
            sig[at] ^= bytes1(uint8(1 << (at % 8)));
        }
        // the counter's four bytes and the last byte, which the stride can miss
        uint256[5] memory more = [uint256(3216), 3217, 3218, 3219, SIG - 1];
        for (uint256 i = 0; i < 5; i++) {
            sig[more[i]] ^= 0x80;
            (, bool yes) = ask(v, p, root, H, sig);
            assertFalse(yes);
            sig[more[i]] ^= 0x80;
        }
        (, bool good) = ask(v, p, root, H, sig);
        assertTrue(good);
    }

    function test_wrong_length() public {
        if (!ffiOn()) return;
        address v = deploy(LeanSphincsFCode.CODE);
        (bytes16 p, bytes16 root, bytes memory sig) = lsf(seedOf("one"), H);
        address key = deploy(abi.encodePacked(SphincsOwnerAccountCode.CODE, abi.encode(bytes32(p), bytes32(root), v, address(0))));
        uint256[9] memory lens = [uint256(0), 1, 16, SIG - 16, SIG - 1, SIG + 1, SIG + 16, 2 * SIG, 4164];
        for (uint256 k = 0; k < lens.length; k++) {
            bytes memory s = new bytes(lens[k]);
            for (uint256 i = 0; i < s.length; i++) s[i] = sig[i % SIG];
            (bool ran, bool yes) = ask(v, p, root, H, s);
            assertFalse(ran || yes);                                         // the verifier reverts
            assertEq(IKey(key).isValidSignature(H, s), bytes4(0xffffffff));  // the key's contract says no
        }
    }

    /// Too little gas never gives a yes: the verifier, and the key's contract around it.
    function test_low_gas() public {
        if (!ffiOn()) return;
        address v = deploy(LeanSphincsFCode.CODE);
        (bytes16 p, bytes16 root, bytes memory sig) = lsf(seedOf("one"), H);
        address key = deploy(abi.encodePacked(SphincsOwnerAccountCode.CODE, abi.encode(bytes32(p), bytes32(root), v, address(0))));
        bytes memory toV = abi.encodeCall(IVerifier.verify, (p, root, H, sig));
        bytes memory toK = abi.encodeWithSelector(0x1626ba7e, H, sig);
        uint256 need;
        for (uint256 gas_ = 2000; gas_ < 80000; gas_ += 173) {
            (bool ok, bytes memory out) = v.staticcall{gas: gas_}(toV);
            bool yes = ok && out.length == 32 && uint256(bytes32(out)) == 1;
            if (yes && need == 0) need = gas_;
            if (need == 0) assertFalse(ok && out.length != 0, "the verifier answered without the gas to check");
            (ok, out) = key.staticcall{gas: gas_}(toK);
            if (ok && out.length == 32 && bytes4(bytes32(out)) == 0x1626ba7e) assertTrue(gas_ >= need && need != 0, "a yes on less gas than a check costs");
        }
        assertTrue(need > 30000, "a check costs more than this");
        console.log("least gas for a yes, about", need);
    }

    function test_the_keys_contract() public {
        if (!ffiOn()) return;
        address v = deploy(LeanSphincsFCode.CODE);
        (bytes16 p, bytes16 root, bytes memory sig) = lsf(seedOf("one"), H);
        IKey key = IKey(deploy(abi.encodePacked(SphincsOwnerAccountCode.CODE, abi.encode(bytes32(p), bytes32(root), v, address(0)))));
        assertEq(key.pkSeed(), bytes32(p));
        assertEq(key.pkRoot(), bytes32(root));
        assertEq(key.verifier(), v);
        assertEq(key.frameModule(), address(0));
        assertEq(key.isValidSignature(H, sig), bytes4(0x1626ba7e));
        assertEq(key.isValidSignature(bytes32(uint256(H) ^ 1), sig), bytes4(0xffffffff));
        // the older form: the bytes whose keccak256 was signed
        bytes memory data = "the bytes a Safe 1.4.1 hands over";
        (,, bytes memory sig2) = lsf(seedOf("one"), keccak256(data));
        assertEq(key.isValidSignature(data, sig2), bytes4(0x20c13b0b));
        assertEq(key.isValidSignature(data, sig), bytes4(0xffffffff));
        assertEq(key.isValidSignature(bytes("other bytes"), sig2), bytes4(0xffffffff));
        sig[SIG / 2] ^= 0x01;
        assertEq(key.isValidSignature(H, sig), bytes4(0xffffffff));
        // it can never send: no frame module, and the frame entry refuses any caller but the protocol's
        (bool ok,) = address(key).call(abi.encodeWithSignature("verifyFrameAndApprove()"));
        assertFalse(ok);
        // what it refuses to be made with: a key with junk under its 16 bytes, a verifier with no code
        assertEq(deploy(abi.encodePacked(SphincsOwnerAccountCode.CODE, abi.encode(bytes32(uint256(bytes32(p)) | 1), bytes32(root), v, address(0)))), address(0));
        assertEq(deploy(abi.encodePacked(SphincsOwnerAccountCode.CODE, abi.encode(bytes32(p), bytes32(root), address(0xdead), address(0)))), address(0));
    }

    /// BothSigner over the key's contract: the leanSphincs-f key signs the hash tied to the chain and the
    /// BothSigner, never the hash itself.
    function test_both_signer_over_the_keys_contract() public {
        if (!ffiOn()) return;
        address v = deploy(LeanSphincsFCode.CODE);
        (bytes16 p, bytes16 root, bytes memory raw) = lsf(seedOf("one"), H);
        address key = deploy(abi.encodePacked(SphincsOwnerAccountCode.CODE, abi.encode(bytes32(p), bytes32(root), v, address(0))));
        bytes memory a = hex"aa01";
        BothSigner b = new BothSigner(address(new YesSigner(H, a)), key);
        (,, bytes memory tied) = lsf(seedOf("one"), b.slhHash(H));
        assertTrue(b.verify(H, abi.encode(a, tied)));
        assertEq(b.isValidSignature(H, abi.encode(a, tied)), bytes4(0x1626ba7e));
        assertEq(b.isValidSignature(abi.encodePacked("a Safe transaction"), abi.encode(a, tied)), bytes4(0x20c13b0b));
        assertFalse(b.verify(H, abi.encode(a, raw)));                        // signed the hash itself
        assertFalse(b.verify(H, abi.encode(hex"aa02", tied)));               // the curve key says no
        assertFalse(b.verify(H, abi.encode(a, hex"")));                      // no second signature
        assertFalse(b.verify(bytes32(uint256(H) ^ 1), abi.encode(a, tied)));
        BothSigner other = new BothSigner(address(new YesSigner(H, a)), key);  // the same keys, another BothSigner
        assertFalse(other.verify(H, abi.encode(a, tied)));
        vm.chainId(block.chainid + 1);                                       // another chain
        assertFalse(b.verify(H, abi.encode(a, tied)));
    }
}

interface ISafe3 {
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

interface ICurveFactoryT {
    function getSigner(uint256 x, uint256 y, uint176 verifiers) external view returns (address);
}

interface IProxyFactory3 {
    function createProxyWithNonce(address singleton, bytes memory initializer, uint256 saltNonce) external returns (address);
}

/// A real Safe 1.4.1 owned by a leanSphincs-f key, with and without a P-256 key beside it. The P-256 half is a
/// WebAuthn message as a wedgie's Safe Signer makes it, checked by Safe's own passkey signer. Needs a fork (it
/// skips without one) and --ffi:
///   forge test --ffi --match-contract LeanSafeTest --fork-url <an Alchemy URL, Ethereum or Base> -vv
contract LeanSafeTest is LeanBase {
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
    address constant VERIFIER = 0x51cc646bd36A19A519e20AffF7E98c9e19a03cd4;

    /// The Safe is what it should be, worked out here and not by the factory: Safe 1.4.1 (L2), this one owner,
    /// one signature needed, no module, the usual fallback handler, and at the address Safe's factory gives
    /// that setup and number.
    function plain(LeanSafeFactory f, address s, address owner) internal view {
        ISafe3 safe = ISafe3(s);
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
        bytes memory init = abi.encodeCall(ISafe3.setup, (owners, 1, address(0), "", HANDLER, address(0), 0, payable(0)));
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
        vm.etch(P256, DAIMO.code);
        (ok, out) = P256.staticcall(abi.encode(h, r, s, x, y));
        require(ok && out.length == 32 && uint256(bytes32(out)) == 1, "no P-256 check on this fork");
    }

    /// A contract signature, as the Safe wants it: the owner, where the bytes start, 0, then the bytes.
    function packed(address owner, bytes memory sig) internal pure returns (bytes memory) {
        return abi.encodePacked(uint256(uint160(owner)), uint256(65), uint8(0), sig.length, sig);
    }

    function hashOf(ISafe3 safe, uint256 value, bytes memory data, address to) internal view returns (bytes32) {
        return safe.getTransactionHash(to, value, data, 0, 0, 0, 0, address(0), address(0), safe.nonce());
    }

    function exec(ISafe3 safe, address to, uint256 value, bytes memory data, bytes memory sigs) internal returns (bool) {
        return safe.execTransaction(to, value, data, 0, 0, 0, 0, address(0), payable(0), sigs);
    }

    /// Runs the send, says what it cost, and checks it can't run twice.
    function run(ISafe3 safe, bytes memory sigs, string memory what) internal {
        uint256 had = TO.balance;
        bytes memory call = abi.encodeCall(ISafe3.execTransaction, (TO, 0.25 ether, "", 0, 0, 0, 0, address(0), payable(0), sigs));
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
        (bytes16 p, bytes16 root,) = lsf(seed, bytes32(0));
        LeanSafeFactory f = new LeanSafeFactory();
        address saidOwner = f.ownerOf(x, y, p, root);
        address saidSafe = f.safeOf(x, y, p, root, 0);
        address saidKey = f.keyOf(p, root);
        assertEq(saidOwner.code.length, 0);
        vm.expectEmit(address(f));
        emit LeanSafeFactory.Made(x, p, saidOwner, saidSafe, y, root, 0);
        uint256 g = gasleft();
        (address o, address s) = f.make(x, y, p, root, 0);
        console.log("make: the first on a chain (it puts the verifier out too)", g - gasleft());
        assertEq(o, saidOwner);
        assertEq(s, saidSafe);
        plain(f, s, o);
        BothSigner owner = BothSigner(o);
        assertEq(owner.curve(), f.curveOf(x, y));
        // the P-256 signer is Safe's own, set to the chain's precompile and no other checker
        assertEq(owner.curve(), ICurveFactoryT(CURVE_FACTORY).getSigner(x, y, uint176(0x100) << 160));
        assertEq(f.verifier(), VERIFIER);
        assertEq(o.codehash, keccak256(address(new BothSigner(owner.curve(), saidKey)).code));
        assertEq(owner.slh(), saidKey);
        assertEq(IKey(saidKey).pkSeed(), bytes32(p));
        assertEq(IKey(saidKey).pkRoot(), bytes32(root));
        assertEq(IKey(saidKey).verifier(), f.verifier());
        assertEq(IKey(saidKey).frameModule(), address(0));
        assertEq(keccak256(f.verifier().code), keccak256(deploy(LeanSphincsFCode.CODE).code));
        // no address depends on the factory: another copy of it says the same
        LeanSafeFactory f2 = new LeanSafeFactory();
        assertEq(f2.safeOf(x, y, p, root, 0), s);
        assertEq(f2.verifier(), f.verifier());
        (address o0, address s0) = f2.make(x, y, p, root, 0);     // made already: the same, no revert
        assertEq(o0, o);
        assertEq(s0, s);
        g = gasleft();
        (, address s1) = f.make(x, y, p, root, 1);
        console.log("make: one more Safe of the same keys", g - gasleft());
        assertEq(s1, f.safeOf(x, y, p, root, 1));
        address s2 = IProxyFactory3(FACTORY).createProxyWithNonce(SAFE_L2, f.initializer(o), 2);     // someone else first
        (, address m2) = f.make(x, y, p, root, 2);
        assertEq(m2, s2);
        // another key, with the verifier there already
        (bytes16 pB, bytes16 rootB,) = lsf(seedOf("both, second"), bytes32(0));
        g = gasleft();
        f.make(x, y, pB, rootB, 0);
        console.log("make: another key, the verifier there already", g - gasleft());

        ISafe3 safe = ISafe3(s);
        assertEq(safe.getOwners().length, 1);
        assertEq(safe.getOwners()[0], o);
        vm.deal(s, 1 ether);
        uint256 had = TO.balance;
        bytes32 h = hashOf(safe, 0.25 ether, "", TO);
        bytes memory a = curve(KEY, h);
        (,, bytes memory b) = lsf(seed, owner.slhHash(h));
        (,, bytes memory raw) = lsf(seed, h);                      // the leanSphincs-f key over the hash itself
        (,, bytes memory otherKey) = lsf(seedOf("both, second"), owner.slhHash(h));
        bytes memory other = curve(0xB0B, h);

        vm.expectRevert(bytes("GS024"));                           // the curve key alone
        exec(safe, TO, 0.25 ether, "", packed(o, abi.encode(a, hex"")));
        vm.expectRevert(bytes("GS024"));                           // the leanSphincs-f key alone
        exec(safe, TO, 0.25 ether, "", packed(o, abi.encode(hex"", b)));
        vm.expectRevert(bytes("GS024"));                           // a leanSphincs-f signature not tied to this owner
        exec(safe, TO, 0.25 ether, "", packed(o, abi.encode(a, raw)));
        vm.expectRevert(bytes("GS024"));                           // another curve key
        exec(safe, TO, 0.25 ether, "", packed(o, abi.encode(other, b)));
        vm.expectRevert(bytes("GS024"));                           // another leanSphincs-f key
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

    /// The leanSphincs-f key alone owns the Safe: it signs the Safe's own hash.
    function test_the_key_alone() public {
        if (!on()) return;
        bytes32 seed = seedOf("plain");
        (bytes16 p, bytes16 root,) = lsf(seed, bytes32(0));
        LeanSafeFactory f = new LeanSafeFactory();
        address saidSafe = f.plainSafeOf(p, root, 0);
        vm.expectEmit(address(f));
        emit LeanSafeFactory.MadePlain(p, root, f.keyOf(p, root), saidSafe, 0);
        (address o, address s) = f.makePlain(p, root, 0);
        assertEq(o, f.keyOf(p, root));
        assertEq(s, saidSafe);
        plain(f, s, o);
        assertEq(IKey(o).pkSeed(), bytes32(p));
        assertEq(IKey(o).pkRoot(), bytes32(root));
        assertEq(IKey(o).verifier(), VERIFIER);
        assertEq(IKey(o).frameModule(), address(0));
        (address o0, address s0) = new LeanSafeFactory().makePlain(p, root, 0);
        assertEq(o0, o);
        assertEq(s0, s);
        ISafe3 safe = ISafe3(s);
        assertEq(safe.getOwners().length, 1);
        assertEq(safe.getOwners()[0], o);
        vm.deal(s, 1 ether);
        bytes32 h = hashOf(safe, 0.25 ether, "", TO);
        (,, bytes memory sig) = lsf(seed, h);
        (,, bytes memory otherKey) = lsf(seedOf("plain, second"), h);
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
        exec(ISafe3(s1), TO, 0.25 ether, "", packed(o, sig));
        run(safe, packed(o, sig), "the key alone:");
    }

    /// Today's SLH-DSA signer (mp/slh/slh.c), 128s, a test key: the root and a signature of hash.
    function slh(bytes32 hash) internal returns (bytes16 root, bytes memory sig) {
        string[] memory c = new string[](3);
        c[0] = "bash";
        c[1] = "-c";
        c[2] = string.concat(
            "mkdir -p cache && { test cache/slhhost -nt ../mp/slh/slh.c || { cc -O2 -DSLH_HOST -o cache/slhhost.$$ ../mp/slh/slh.c && mv cache/slhhost.$$ cache/slhhost; }; }",
            " && cache/slhhost 0 000102030405060708090a0b0c0d0e0f 101112131415161718191a1b1c1d1e1f ", OLD_SEED,
            " $(echo 0000", vm.toString(abi.encodePacked(hash)), " | sed s/0x//) | tr -d '\\n' | sed s/0x//");
        bytes memory out = vm.ffi(c);
        // forge-lint: disable-next-line(unsafe-typecast)
        root = bytes16(out);
        sig = new bytes(out.length - 16);
        for (uint256 i = 0; i < sig.length; i++) sig[i] = out[i + 16];
    }

    string constant OLD_SEED = "202122232425262728292a2b2c2d2e2f";

    /// Today's /pqsafe Safes move over and keep their address. Here: one an SLH-DSA key owns alone swaps that
    /// owner for the one that needs leanSphincs-f and P-256. After, the SLH-DSA key moves nothing.
    function test_todays_slh_safe_moves_over() public {
        if (!on()) return;
        (uint256 x, uint256 y) = vm.publicKeyP256(KEY);
        bytes32 seed = seedOf("move");
        (bytes16 p, bytes16 root,) = lsf(seed, bytes32(0));
        LeanSafeFactory f = new LeanSafeFactory();
        address both = f.ensure(x, y, p, root);
        assertEq(both, f.ownerOf(x, y, p, root));
        assertEq(f.ensure(x, y, p, root), both);                   // there already: no revert

        (bytes16 oldRoot,) = slh(bytes32(0));
        (address old, address s) = new SlhSafeFactory().make(bytes16(vm.parseBytes(string.concat("0x", OLD_SEED))), oldRoot, false, 0);
        ISafe3 safe = ISafe3(s);
        vm.deal(s, 1 ether);
        bytes memory swap = abi.encodeCall(ISafe3.swapOwner, (address(1), old, both));
        (, bytes memory sig) = slh(hashOf(safe, 0, swap, s));
        assertTrue(exec(safe, s, 0, swap, packed(old, sig)));
        assertEq(safe.getOwners().length, 1);
        assertEq(safe.getOwners()[0], both);

        bytes32 h = hashOf(safe, 0.25 ether, "", TO);
        (, bytes memory alone) = slh(h);
        vm.expectRevert(bytes("GS026"));                           // the old owner is no owner now
        exec(safe, TO, 0.25 ether, "", packed(old, alone));
        (,, bytes memory b) = lsf(seed, BothSigner(both).slhHash(h));
        bytes memory a = curve(KEY, h);
        vm.expectRevert(bytes("GS024"));                           // the new owner, the curve key alone
        exec(safe, TO, 0.25 ether, "", packed(both, abi.encode(a, hex"")));
        run(safe, packed(both, abi.encode(a, b)), "after the move:");
    }

    /// The other way to the same owner: a Safe a leanSphincs-f key owns alone adds the P-256 key beside it.
    function test_a_key_alone_safe_moves_to_both() public {
        if (!on()) return;
        (uint256 x, uint256 y) = vm.publicKeyP256(KEY);
        bytes32 seed = seedOf("move");
        (bytes16 p, bytes16 root,) = lsf(seed, bytes32(0));
        LeanSafeFactory f = new LeanSafeFactory();
        (address old, address s) = f.makePlain(p, root, 0);
        address both = f.ensure(x, y, p, root);
        ISafe3 safe = ISafe3(s);
        vm.deal(s, 1 ether);
        bytes memory swap = abi.encodeCall(ISafe3.swapOwner, (address(1), old, both));
        (,, bytes memory sig) = lsf(seed, hashOf(safe, 0, swap, s));
        assertTrue(exec(safe, s, 0, swap, packed(old, sig)));
        assertEq(safe.getOwners()[0], both);
        bytes32 h = hashOf(safe, 0.25 ether, "", TO);
        (,, bytes memory alone) = lsf(seed, h);
        vm.expectRevert(bytes("GS026"));
        exec(safe, TO, 0.25 ether, "", packed(old, alone));
        bytes memory a = curve(KEY, h);
        vm.expectRevert(bytes("GS024"));                           // the same signature, handed to the new owner
        exec(safe, TO, 0.25 ether, "", packed(both, abi.encode(a, alone)));
        (,, bytes memory b) = lsf(seed, BothSigner(both).slhHash(h));
        run(safe, packed(both, abi.encode(a, b)), "after adding the P-256 key:");
    }
}
