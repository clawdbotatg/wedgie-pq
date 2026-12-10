// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

interface ILeanSphincs {
    function verify(bytes32 P, bytes32 root, bytes32 m0, bytes32 m1, bytes calldata sig) external pure returns (bool);
}

/// One leanSPHINCS public key (github.com/ethereum/lean-sphincs), as a Safe owner or as BothSigner's second key.
/// It holds the key and hands every signature to their verifier. The key signs 36 bytes: the hash, then four
/// zero bytes. No storage, no owner, nothing to change. NOT AUDITED.
/// The check can't tell what a hash is for. So the signer builds every hash it signs itself, from what it shows
/// (a Safe transaction's fields), and never signs 32 bytes someone hands it. Lose the key: no way back.
/// For Safe 1.4.1 and later only: Safe 1.3.0 hands an owner a signed message's own bytes, not tied to the Safe.
contract LeanKey {
    address public immutable verifier;
    bytes18 public immutable P;
    bytes18 public immutable root;

    constructor(bytes18 P_, bytes18 root_, address verifier_) {
        P = P_;
        root = root_;
        verifier = verifier_;
    }

    /// EIP-1271.
    function isValidSignature(bytes32 hash, bytes calldata sig) external view returns (bytes4) {
        return verify(hash, sig) ? bytes4(0x1626ba7e) : bytes4(0xffffffff);
    }

    /// The older form (Safe 1.4.1 calls this one, with the bytes whose keccak256 is the hash).
    function isValidSignature(bytes calldata data, bytes calldata sig) external view returns (bytes4) {
        return verify(keccak256(data), sig) ? bytes4(0x20c13b0b) : bytes4(0xffffffff);
    }

    /// True if sig is this key's signature of hash. A verifier with no code reverts.
    function verify(bytes32 hash, bytes calldata sig) public view returns (bool) {
        return ILeanSphincs(verifier).verify(bytes32(P), bytes32(root), hash, bytes32(0), sig);
    }
}
