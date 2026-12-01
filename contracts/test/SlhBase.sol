// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {SlhSigner} from "../src/SlhSigner.sol";

/// What every SlhSigner test shares.
abstract contract SlhBase is Test {
    struct V {
        bool fast;
        bytes32 hash;
        bytes16 root;
        bytes16 seed;
        bytes sig;
    }

    address constant SHA256 = address(2);

    /// Our own six vectors: signatures by the wedgie's signer (mp/slh/slh.c), which OpenSSL also accepts.
    function vectors() internal view returns (V[] memory vs) {
        string memory j = vm.readFile("test/vectors.json");
        vs = new V[](6);
        for (uint256 i = 0; i < 6; i++) {
            string memory at = string.concat(".[", vm.toString(i), "].");
            vs[i] = V({
                fast: vm.parseJsonBool(j, string.concat(at, "fast")),
                hash: sha256(abi.encodePacked("slh vector ", i)),      // what each vector signed
                root: bytes16(vm.parseJsonBytes(j, string.concat(at, "root"))),
                seed: bytes16(vm.parseJsonBytes(j, string.concat(at, "seed"))),
                sig: vm.parseJsonBytes(j, string.concat(at, "sig"))
            });
        }
    }

    function sigLen(bool fast) internal pure returns (uint256) {
        return fast ? 17088 : 7856;
    }

    /// s.verify(hash, sig), giving back the memory the call used: a test can ask thousands of times.
    function ask(SlhSigner s, bytes32 hash, bytes memory sig) internal view returns (bool ok) {
        uint256 free;
        assembly { free := mload(0x40) }
        ok = s.verify(hash, sig);
        assembly { mstore(0x40, free) }
    }

    /// Calls `to` with `data` and exactly `gas_`. yes: it ran and answered anything but false.
    function askGas(address to, bytes memory data, uint256 gas_) internal view returns (bool ran, bool yes) {
        assembly {
            mstore(0, 0)
            ran := staticcall(gas_, to, add(data, 32), mload(data), 0, 32)
            yes := and(ran, iszero(iszero(mload(0))))
        }
    }

    function flip(bytes memory b, uint256 bit) internal pure {
        b[bit >> 3] = bytes1(uint8(b[bit >> 3]) ^ uint8(1 << (bit & 7)));
    }

    function cut(bytes memory b, uint256 from, uint256 to) internal pure returns (bytes memory o) {
        o = new bytes(to - from);
        for (uint256 i = 0; i < o.length; i++) o[i] = b[from + i];
    }
}
