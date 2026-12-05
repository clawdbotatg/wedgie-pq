// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {SlhSigner} from "../src/SlhSigner.sol";
import {BothSigner} from "../src/BothSigner.sol";

/// Every Safe address depends on SlhSigner's exact creation code. A different compiler or setting would
/// silently give every key a new Safe address (review 12-01, N2): this fails first.
contract PinTest is Test {
    function test_signer_code_is_the_deployed_one() public pure {
        assertEq(keccak256(type(SlhSigner).creationCode), 0xb13bab45840cd1f449a7c2fdd84692307de47b7fc05c44cd1554bc95e12552c2);
    }

    /// The same for the owner that needs both keys: its address is worked out from its code too.
    function test_both_code_is_pinned() public pure {
        assertEq(keccak256(type(BothSigner).creationCode), 0xd187342168c9f4ff52bf227d31f95ad82e5d997c35cf7aec02841dac65169945);
    }
}
