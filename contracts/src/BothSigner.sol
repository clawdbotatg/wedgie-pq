// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// A Safe owner that is two keys at once: a signature is good only when BOTH say so.
///   curve: Safe's passkey signer (P-256). A wedgie's chip key (it can't be copied out) or a phone's passkey
///          (the phone's maker syncs it to its cloud).
///   slh:   a post-quantum signer, any EIP-1271 contract. Today LeanKey (leanSPHINCS, the Ethereum Foundation's:
///          hashes only, a quantum computer can't forge it). The name is from the first one, SlhSigner (SLH-DSA).
///          It stays: a new name would change this contract's bytes and every address made from them.
/// Someone who breaks P-256 still needs the post-quantum key. Someone who copies the post-quantum key, or finds
/// a fault in its check, still needs the chip. The signature is abi.encode(bytes curveSignature, bytes pqSignature).
///
/// The curve key signs the hash itself. The post-quantum key signs slhHash(hash): the hash tied to this chain
/// and this contract, so a post-quantum signature made for anything else is never an approval here.
/// Never make `curve` an owner of the same Safe by itself: it signs the Safe's own hash, so every old
/// signature of its would count alone.
/// For Safe 1.4.1 and later only. Safe 1.3.0 hands an owner a signed message's own bytes, not tied to the
/// Safe: two 1.3.0 Safes with this owner would take each other's signed messages (transactions are fine).
/// No storage, no owner, nothing to change. NOT AUDITED.
contract BothSigner {
    bytes4 internal constant MAGIC = 0x1626ba7e;
    bytes32 public constant DOMAIN = keccak256("wedgie-pq BothSigner v1");

    address public immutable curve;
    address public immutable slh;

    constructor(address curve_, address slh_) {
        curve = curve_;
        slh = slh_;
    }

    /// What the post-quantum key signs for `hash`.
    function slhHash(bytes32 hash) public view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN, block.chainid, address(this), hash));
    }

    /// EIP-1271.
    function isValidSignature(bytes32 hash, bytes calldata sig) external view returns (bytes4) {
        return verify(hash, sig) ? MAGIC : bytes4(0xffffffff);
    }

    /// The older form (Safe 1.4.1 calls this one, with the bytes whose keccak256 is the hash).
    function isValidSignature(bytes calldata data, bytes calldata sig) external view returns (bytes4) {
        return verify(keccak256(data), sig) ? bytes4(0x20c13b0b) : bytes4(0xffffffff);
    }

    /// True if sig holds both keys' signatures for hash. Bytes that aren't two byte strings revert.
    function verify(bytes32 hash, bytes calldata sig) public view returns (bool) {
        (bytes memory a, bytes memory b) = abi.decode(sig, (bytes, bytes));
        return says(curve, hash, a) && says(slh, slhHash(hash), b);
    }

    /// A signer says yes only with code, no revert, and exactly the 32-byte EIP-1271 answer.
    function says(address signer, bytes32 hash, bytes memory sig) private view returns (bool) {
        if (signer.code.length == 0) return false;
        (bool ok, bytes memory r) = signer.staticcall(abi.encodeWithSelector(MAGIC, hash, sig));
        return ok && r.length == 32 && bytes32(r) == bytes32(MAGIC);
    }
}
