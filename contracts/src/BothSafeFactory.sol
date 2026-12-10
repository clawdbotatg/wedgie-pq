// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {SlhSigner} from "./SlhSigner.sol";
import {BothSigner} from "./BothSigner.sol";

interface ISafeFactory {
    function createProxyWithNonce(address singleton, bytes memory initializer, uint256 saltNonce) external returns (address);
    function proxyCreationCode() external pure returns (bytes memory);
}

interface ISafeSetup2 {
    function setup(address[] calldata owners, uint256 threshold, address to, bytes calldata data, address fallbackHandler,
        address paymentToken, uint256 payment, address payable paymentReceiver) external;
}

interface ICurveFactory {
    function getSigner(uint256 x, uint256 y, uint176 verifiers) external view returns (address);
    function createSigner(uint256 x, uint256 y, uint176 verifiers) external returns (address);
}

/// Makes a Safe 1.4.1 whose only owner needs two keys (BothSigner): a P-256 key and an SLH-DSA key. One
/// transaction. No address depends on this factory: the SlhSigner and the BothSigner go out through the
/// deterministic deployer (salt 0), the P-256 signer through Safe's passkey factory, the Safe through Safe's
/// factory. Anyone can work every address out from the keys alone, and anyone may make them, here or
/// anywhere else. Everything is made only if it isn't there yet. No owner, no storage. It is never asked when a
/// Safe checks a signature. NOT AUDITED.
///
/// Lose either key (a dead chip, a lost wedgie) and the Safe is frozen for good: there is no way back. While
/// both keys still work, a Safe can add a second both-keys owner of another wedgie.
/// Never make the P-256 signer (curveOf) an owner of the same Safe by itself: it signs the Safe's own hash, so
/// every old signature of its would count alone. The P-256 key is meant to be a wedgie's chip key, which can't
/// be copied out. A phone's passkey is synced to its maker's cloud.
/// For Safe 1.4.1 and later only (this factory makes 1.4.1): Safe 1.3.0 hands an owner a signed message's own
/// bytes, not tied to the Safe.
contract BothSafeFactory {
    address public constant DEPLOYER = 0x4e59b44847b379578588920cA78FbF26c0B4956C;
    address public constant CURVE_FACTORY = 0x1d31F259eE307358a26dFb23EB365939E8641195;
    /// The chain's P-256 precompile (EIP-7951 / RIP-7212) and no fallback contract. Only for chains that have
    /// it at 0x100 (Ethereum and Base do, asked 12-10). On a chain without it a both-keys Safe can be made at
    /// the same address and can never sign: never send money to one there.
    uint176 public constant VERIFIERS = uint176(0x100) << 160;
    address public constant SAFE_FACTORY = 0x4e1DCf7AD4e460CfD30791CCC4F9c8a4f820ec67;
    address public constant SAFE_L2 = 0x29fcB43b46531BcA003ddC8FCB67FFE91900C762;
    address public constant HANDLER = 0xfd0732Dc9E303f09fCEf3a7388Ad10A83459Ec99;

    /// For looking on only. Anyone can call make with someone else's x or seed, so a log is no proof a Safe is
    /// yours: an app works its Safes out from its own keys (safeOf), never from these. `seed` here and below is
    /// PK.seed, the public key's first half. Never the secret seed.
    event Made(uint256 indexed x, bytes16 indexed seed, address owner, address safe, uint256 y, bytes16 root, bool fast, uint256 n);

    function at(bytes memory init) internal pure returns (address) {
        return address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), DEPLOYER, bytes32(0), keccak256(init))))));
    }

    function slhInit(bytes16 seed, bytes16 root, bool fast) internal pure returns (bytes memory) {
        return abi.encodePacked(type(SlhSigner).creationCode, abi.encode(seed, root, fast));
    }

    function bothInit(address curve, address slh) internal pure returns (bytes memory) {
        return abi.encodePacked(type(BothSigner).creationCode, abi.encode(curve, slh));
    }

    /// Where the P-256 key's signer is, or will be (Safe's passkey signer).
    function curveOf(uint256 x, uint256 y) public view returns (address) {
        return ICurveFactory(CURVE_FACTORY).getSigner(x, y, VERIFIERS);
    }

    /// Where the SLH-DSA key's signer is, or will be.
    function slhOf(bytes16 seed, bytes16 root, bool fast) public pure returns (address) {
        return at(slhInit(seed, root, fast));
    }

    /// Where the owner contract that needs both is, or will be.
    function ownerOf(uint256 x, uint256 y, bytes16 seed, bytes16 root, bool fast) public view returns (address) {
        return at(bothInit(curveOf(x, y), slhOf(seed, root, fast)));
    }

    function initializer(address owner) public pure returns (bytes memory) {
        address[] memory owners = new address[](1);
        owners[0] = owner;
        return abi.encodeCall(ISafeSetup2.setup, (owners, 1, address(0), "", HANDLER, address(0), 0, payable(0)));
    }

    /// Where these keys' Safe number n is, or will be.
    function safeOf(uint256 x, uint256 y, bytes16 seed, bytes16 root, bool fast, uint256 n) public view returns (address) {
        bytes32 salt = keccak256(abi.encodePacked(keccak256(initializer(ownerOf(x, y, seed, root, fast))), n));
        bytes32 code = keccak256(abi.encodePacked(ISafeFactory(SAFE_FACTORY).proxyCreationCode(), uint256(uint160(SAFE_L2))));
        return address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), SAFE_FACTORY, salt, code)))));
    }

    /// Puts init's contract at its address, unless it is there already.
    function put(bytes memory init) internal returns (address a) {
        a = at(init);
        if (a.code.length != 0) return a;
        (bool ok,) = DEPLOYER.call(abi.encodePacked(bytes32(0), init));
        require(ok && a.code.length != 0, "not made");
    }

    /// Makes the three signer contracts (ensure) and Safe number n, each only if it isn't there yet: someone
    /// who made any of them first can't make this revert.
    function make(uint256 x, uint256 y, bytes16 seed, bytes16 root, bool fast, uint256 n) external returns (address owner, address safe) {
        owner = ensure(x, y, seed, root, fast);
        safe = safeOf(x, y, seed, root, fast, n);
        if (safe.code.length == 0) {
            require(ISafeFactory(SAFE_FACTORY).createProxyWithNonce(SAFE_L2, initializer(owner), n) == safe, "not the Safe");
            emit Made(x, seed, owner, safe, y, root, fast, n);
        }
    }

    /// The three signer contracts alone, for a Safe that exists already. That Safe adds this owner, then this
    /// owner signs the old one off (never swapOwner: a new owner that can't sign would lock the Safe). Nothing
    /// here proves the keys can sign. A Safe's address is tied to its first owner: on a chain where it isn't
    /// made yet, anyone can make it with that one, so the old owner stays the owner there.
    function ensure(uint256 x, uint256 y, bytes16 seed, bytes16 root, bool fast) public returns (address owner) {
        address curve = curveOf(x, y);
        if (curve.code.length == 0) require(ICurveFactory(CURVE_FACTORY).createSigner(x, y, VERIFIERS) == curve, "not the signer");
        owner = put(bothInit(curve, put(slhInit(seed, root, fast))));
    }
}
