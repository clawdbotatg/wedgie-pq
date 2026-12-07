// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {BothSigner} from "./BothSigner.sol";
import {LeanSphincsFCode} from "./LeanSphincsFCode.sol";
import {SphincsOwnerAccountCode} from "./SphincsOwnerAccountCode.sol";

interface ISafeFactory3 {
    function createProxyWithNonce(address singleton, bytes memory initializer, uint256 saltNonce) external returns (address);
    function proxyCreationCode() external pure returns (bytes memory);
}

interface ISafeSetup3 {
    function setup(address[] calldata owners, uint256 threshold, address to, bytes calldata data, address fallbackHandler,
        address paymentToken, uint256 payment, address payable paymentReceiver) external;
}

interface ICurveFactory3 {
    function getSigner(uint256 x, uint256 y, uint176 verifiers) external view returns (address);
    function createSigner(uint256 x, uint256 y, uint176 verifiers) external returns (address);
}

/// Makes a Safe 1.4.1 owned by a leanSphincs-f key (SPHINCS-, github.com/nconsigny/SPHINCS-). Two kinds:
///   make:      the only owner is BothSigner: a P-256 key (Safe's passkey signer) AND the leanSphincs-f key.
///   makePlain: the only owner is the leanSphincs-f key alone.
/// The verifier and the key's owner contract are SPHINCS-'s own code, byte for byte (LeanSphincsFCode,
/// SphincsOwnerAccountCode). BothSigner is ours, unchanged.
///
/// No address depends on this factory: the verifier, the key's owner contract and the BothSigner go out through
/// the deterministic deployer (salt 0), the P-256 signer through Safe's passkey factory, the Safe through Safe's
/// factory. Anyone can work every address out from the keys alone, and anyone may make them, here or anywhere
/// else. Everything is made only if it isn't there yet. No owner, no storage. NOT AUDITED.
contract LeanSafeFactory {
    address public constant DEPLOYER = 0x4e59b44847b379578588920cA78FbF26c0B4956C;
    address public constant CURVE_FACTORY = 0x1d31F259eE307358a26dFb23EB365939E8641195;
    /// The chain's P-256 precompile (EIP-7951 / RIP-7212) and no fallback contract.
    uint176 public constant VERIFIERS = uint176(0x100) << 160;
    address public constant SAFE_FACTORY = 0x4e1DCf7AD4e460CfD30791CCC4F9c8a4f820ec67;
    address public constant SAFE_L2 = 0x29fcB43b46531BcA003ddC8FCB67FFE91900C762;
    address public constant HANDLER = 0xfd0732Dc9E303f09fCEf3a7388Ad10A83459Ec99;

    event Made(uint256 indexed x, bytes16 indexed seed, address owner, address safe, uint256 y, bytes16 root, uint256 n);
    event MadePlain(bytes16 indexed seed, bytes16 indexed root, address owner, address safe, uint256 n);

    function at(bytes memory init) internal pure returns (address) {
        return address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), DEPLOYER, bytes32(0), keccak256(init))))));
    }

    /// The one leanSphincs-f verifier every key shares. The same address on every chain.
    function verifier() public pure returns (address) {
        return at(LeanSphincsFCode.CODE);
    }

    /// seed and root are the public key's two halves (P and the root), 16 bytes each. SPHINCS-'s contracts take
    /// each as a 32-byte word with the 16 bytes at the top.
    function keyInit(bytes16 seed, bytes16 root) internal pure returns (bytes memory) {
        return abi.encodePacked(SphincsOwnerAccountCode.CODE, abi.encode(bytes32(seed), bytes32(root), verifier(), address(0)));
    }

    function bothInit(address curve, address key) internal pure returns (bytes memory) {
        return abi.encodePacked(type(BothSigner).creationCode, abi.encode(curve, key));
    }

    /// Where the leanSphincs-f key's own contract (SphincsOwnerAccount) is, or will be.
    function keyOf(bytes16 seed, bytes16 root) public pure returns (address) {
        return at(keyInit(seed, root));
    }

    /// Where the P-256 key's signer is, or will be (Safe's passkey signer).
    function curveOf(uint256 x, uint256 y) public view returns (address) {
        return ICurveFactory3(CURVE_FACTORY).getSigner(x, y, VERIFIERS);
    }

    /// Where the owner contract that needs both keys is, or will be.
    function ownerOf(uint256 x, uint256 y, bytes16 seed, bytes16 root) public view returns (address) {
        return at(bothInit(curveOf(x, y), keyOf(seed, root)));
    }

    function initializer(address owner) public pure returns (bytes memory) {
        address[] memory owners = new address[](1);
        owners[0] = owner;
        return abi.encodeCall(ISafeSetup3.setup, (owners, 1, address(0), "", HANDLER, address(0), 0, payable(0)));
    }

    /// Where the Safe number n of this one owner is, or will be.
    function safeAt(address owner, uint256 n) public view returns (address) {
        bytes32 salt = keccak256(abi.encodePacked(keccak256(initializer(owner)), n));
        bytes32 code = keccak256(abi.encodePacked(ISafeFactory3(SAFE_FACTORY).proxyCreationCode(), uint256(uint160(SAFE_L2))));
        return address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), SAFE_FACTORY, salt, code)))));
    }

    /// Where these two keys' Safe number n is, or will be.
    function safeOf(uint256 x, uint256 y, bytes16 seed, bytes16 root, uint256 n) public view returns (address) {
        return safeAt(ownerOf(x, y, seed, root), n);
    }

    /// Where the leanSphincs-f key's own Safe number n (no second key) is, or will be.
    function plainSafeOf(bytes16 seed, bytes16 root, uint256 n) public view returns (address) {
        return safeAt(keyOf(seed, root), n);
    }

    /// Puts init's contract at its address, unless it is there already.
    function put(bytes memory init) internal returns (address a) {
        a = at(init);
        if (a.code.length != 0) return a;
        (bool ok,) = DEPLOYER.call(abi.encodePacked(bytes32(0), init));
        require(ok && a.code.length != 0, "not made");
    }

    /// The shared verifier and this key's own contract, each only if it isn't there yet.
    function ensureKey(bytes16 seed, bytes16 root) public returns (address key) {
        put(LeanSphincsFCode.CODE);          // first: the key's contract refuses a verifier with no code
        key = put(keyInit(seed, root));
    }

    /// The signer contracts alone, for a Safe that exists already (it swaps its owner for this one).
    function ensure(uint256 x, uint256 y, bytes16 seed, bytes16 root) public returns (address owner) {
        address curve = curveOf(x, y);
        if (curve.code.length == 0) require(ICurveFactory3(CURVE_FACTORY).createSigner(x, y, VERIFIERS) == curve, "not the signer");
        owner = put(bothInit(curve, ensureKey(seed, root)));
    }

    function safe_(address owner, uint256 n) internal returns (address safe, bool made) {
        safe = safeAt(owner, n);
        if (safe.code.length == 0) {
            require(ISafeFactory3(SAFE_FACTORY).createProxyWithNonce(SAFE_L2, initializer(owner), n) == safe, "not the Safe");
            made = true;
        }
    }

    /// Makes the signer contracts and Safe number n, each only if it isn't there yet: someone who made any of
    /// them first can't make this revert.
    function make(uint256 x, uint256 y, bytes16 seed, bytes16 root, uint256 n) external returns (address owner, address safe) {
        owner = ensure(x, y, seed, root);
        bool made;
        (safe, made) = safe_(owner, n);
        if (made) emit Made(x, seed, owner, safe, y, root, n);
    }

    /// The same with the leanSphincs-f key as the only owner, no second key.
    function makePlain(bytes16 seed, bytes16 root, uint256 n) external returns (address owner, address safe) {
        owner = ensureKey(seed, root);
        bool made;
        (safe, made) = safe_(owner, n);
        if (made) emit MadePlain(seed, root, owner, safe, n);
    }
}
