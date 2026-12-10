// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {BothSigner} from "./BothSigner.sol";
import {LeanKey} from "./LeanKey.sol";
import {LeanSphincsCode} from "./LeanSphincsCode.sol";

interface ISafeFactory4 {
    function createProxyWithNonce(address singleton, bytes memory initializer, uint256 saltNonce) external returns (address);
    function proxyCreationCode() external pure returns (bytes memory);
}

interface ISafeSetup4 {
    function setup(address[] calldata owners, uint256 threshold, address to, bytes calldata data, address fallbackHandler,
        address paymentToken, uint256 payment, address payable paymentReceiver) external;
}

interface ICurveFactory4 {
    function getSigner(uint256 x, uint256 y, uint176 verifiers) external view returns (address);
    function createSigner(uint256 x, uint256 y, uint176 verifiers) external returns (address);
}

/// Makes a Safe 1.4.1 owned by a leanSPHINCS key (github.com/ethereum/lean-sphincs). Two kinds:
///   make:      the only owner is BothSigner: a P-256 key (Safe's passkey signer) AND the leanSPHINCS key.
///   makePlain: the only owner is the leanSPHINCS key alone (LeanKey).
/// The verifier is ethereum/lean-sphincs's own code, byte for byte (LeanSphincsCode). LeanKey and BothSigner are
/// ours.
///
/// No address depends on this factory: the verifier, the key's contract and the BothSigner go out through the
/// deterministic deployer (salt 0), the P-256 signer through Safe's passkey factory, the Safe through Safe's
/// factory. Anyone can work every address out from the keys alone, and anyone may make them, here or anywhere
/// else. Everything is made only if it isn't there yet. No owner, no storage. It is never asked when a Safe
/// checks a signature. NOT AUDITED.
contract SphincsSafeFactory {
    address public constant DEPLOYER = 0x4e59b44847b379578588920cA78FbF26c0B4956C;
    address public constant CURVE_FACTORY = 0x1d31F259eE307358a26dFb23EB365939E8641195;
    /// The chain's P-256 precompile (EIP-7951 / RIP-7212) and no fallback contract. Only for chains that have
    /// it at 0x100 (Ethereum and Base do, asked 12-10). On a chain without it a both-keys Safe can be made at
    /// the same address and can never sign: never send money to one there.
    uint176 public constant VERIFIERS = uint176(0x100) << 160;
    address public constant SAFE_FACTORY = 0x4e1DCf7AD4e460CfD30791CCC4F9c8a4f820ec67;
    address public constant SAFE_L2 = 0x29fcB43b46531BcA003ddC8FCB67FFE91900C762;
    address public constant HANDLER = 0xfd0732Dc9E303f09fCEf3a7388Ad10A83459Ec99;

    /// For looking on only. Anyone can call make with someone else's x or pkSeed, so a log is no proof a Safe is
    /// yours: an app works its Safes out from its own keys (safeOf, plainSafeOf), never from these.
    event Made(uint256 indexed x, bytes18 indexed pkSeed, address owner, address safe, uint256 y, bytes18 root, uint256 n);
    event MadePlain(bytes18 indexed pkSeed, bytes18 indexed root, address owner, address safe, uint256 n);

    function at(bytes memory init) internal pure returns (address) {
        return address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), DEPLOYER, bytes32(0), keccak256(init))))));
    }

    /// The one leanSPHINCS verifier every key shares. The same address on every chain.
    function verifier() public pure returns (address) {
        return at(LeanSphincsCode.CODE);
    }

    /// pkSeed and root are the PUBLIC key's two halves (P and the root), 18 bytes each. Never the secret seed.
    function keyInit(bytes18 pkSeed, bytes18 root) internal pure returns (bytes memory) {
        return abi.encodePacked(type(LeanKey).creationCode, abi.encode(pkSeed, root, verifier()));
    }

    function bothInit(address curve, address key) internal pure returns (bytes memory) {
        return abi.encodePacked(type(BothSigner).creationCode, abi.encode(curve, key));
    }

    /// Where the leanSPHINCS key's own contract (LeanKey) is, or will be.
    function keyOf(bytes18 pkSeed, bytes18 root) public pure returns (address) {
        return at(keyInit(pkSeed, root));
    }

    /// Where the P-256 key's signer is, or will be (Safe's passkey signer).
    function curveOf(uint256 x, uint256 y) public view returns (address) {
        return ICurveFactory4(CURVE_FACTORY).getSigner(x, y, VERIFIERS);
    }

    /// Where the owner contract that needs both keys is, or will be.
    function ownerOf(uint256 x, uint256 y, bytes18 pkSeed, bytes18 root) public view returns (address) {
        return at(bothInit(curveOf(x, y), keyOf(pkSeed, root)));
    }

    function initializer(address owner) public pure returns (bytes memory) {
        address[] memory owners = new address[](1);
        owners[0] = owner;
        return abi.encodeCall(ISafeSetup4.setup, (owners, 1, address(0), "", HANDLER, address(0), 0, payable(0)));
    }

    /// Where the Safe number n of this one owner is, or will be.
    function safeAt(address owner, uint256 n) public view returns (address) {
        bytes32 salt = keccak256(abi.encodePacked(keccak256(initializer(owner)), n));
        bytes32 code = keccak256(abi.encodePacked(ISafeFactory4(SAFE_FACTORY).proxyCreationCode(), uint256(uint160(SAFE_L2))));
        return address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), SAFE_FACTORY, salt, code)))));
    }

    /// Where these two keys' Safe number n is, or will be.
    function safeOf(uint256 x, uint256 y, bytes18 pkSeed, bytes18 root, uint256 n) public view returns (address) {
        return safeAt(ownerOf(x, y, pkSeed, root), n);
    }

    /// Where the leanSPHINCS key's own Safe number n (no second key) is, or will be.
    function plainSafeOf(bytes18 pkSeed, bytes18 root, uint256 n) public view returns (address) {
        return safeAt(keyOf(pkSeed, root), n);
    }

    /// Puts init's contract at its address, unless it is there already.
    function put(bytes memory init) internal returns (address a) {
        a = at(init);
        if (a.code.length != 0) return a;
        (bool ok,) = DEPLOYER.call(abi.encodePacked(bytes32(0), init));
        require(ok && a.code.length != 0, "not made");
    }

    /// The shared verifier and this key's own contract, each only if it isn't there yet.
    function ensureKey(bytes18 pkSeed, bytes18 root) public returns (address key) {
        put(LeanSphincsCode.CODE);
        key = put(keyInit(pkSeed, root));
    }

    /// The signer contracts alone, for a Safe that exists already. That Safe adds this owner, then this owner
    /// signs the old one off (never swapOwner: a new owner that can't sign would lock the Safe). A Safe's
    /// address is tied to its first owner: on a chain where it isn't made yet, anyone can make it with that one.
    function ensure(uint256 x, uint256 y, bytes18 pkSeed, bytes18 root) public returns (address owner) {
        address curve = curveOf(x, y);
        if (curve.code.length == 0) require(ICurveFactory4(CURVE_FACTORY).createSigner(x, y, VERIFIERS) == curve, "not the signer");
        owner = put(bothInit(curve, ensureKey(pkSeed, root)));
    }

    function safe_(address owner, uint256 n) internal returns (address safe, bool made) {
        safe = safeAt(owner, n);
        if (safe.code.length == 0) {
            require(ISafeFactory4(SAFE_FACTORY).createProxyWithNonce(SAFE_L2, initializer(owner), n) == safe, "not the Safe");
            made = true;
        }
    }

    /// Makes the signer contracts and Safe number n, each only if it isn't there yet: someone who made any of
    /// them first can't make this revert.
    function make(uint256 x, uint256 y, bytes18 pkSeed, bytes18 root, uint256 n) external returns (address owner, address safe) {
        owner = ensure(x, y, pkSeed, root);
        bool made;
        (safe, made) = safe_(owner, n);
        if (made) emit Made(x, pkSeed, owner, safe, y, root, n);
    }

    /// The same with the leanSPHINCS key as the only owner, no second key.
    function makePlain(bytes18 pkSeed, bytes18 root, uint256 n) external returns (address owner, address safe) {
        owner = ensureKey(pkSeed, root);
        bool made;
        (safe, made) = safe_(owner, n);
        if (made) emit MadePlain(pkSeed, root, owner, safe, n);
    }
}
