// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {SlhSigner} from "../src/SlhSigner.sol";
import {BothSigner} from "../src/BothSigner.sol";
import {BothSafeFactory} from "../src/BothSafeFactory.sol";
import {SlhSafeFactory} from "../src/SlhSafeFactory.sol";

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

    /// The two factories on Ethereum and Base (0xAFC1...729b, 0xe664...4947) have exactly this code: asked of
    /// both chains 12-10, and test/SlhFork.t.sol asks again on a fork. Plain `forge test` (foundry.toml's
    /// settings; another --evm-version compiles other bytes and fails here, as it should).
    function test_factories_are_this_source() public pure {
        assertEq(keccak256(type(BothSafeFactory).runtimeCode), 0xcf7baac2582126d7afee151d2824a17700b5296258593cdfa89e0514fc0a5c89); // gitleaks:allow (a code hash)
        assertEq(keccak256(type(SlhSafeFactory).runtimeCode), 0x7cf47661d1c9f26d8bbcab6a2c4484d67f898a11811f471246ca2881823ff6f4); // gitleaks:allow (a code hash)
    }
}
