// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {console} from "forge-std/Test.sol";
import {SlhSigner} from "../src/SlhSigner.sol";
import {SlhBase} from "./SlhBase.sol";

/// Too little gas, or a SHA-256 precompile that fails or lies, must never turn into "yes".
/// On each of our six vectors:
///   need[i] is the least gas at which verify says yes (found by halving). It must be the honest cost.
///   Below it: never yes, for the good signature. At any gas: never yes, for a bad one.
contract GasTest is SlhBase {
    V[] vs;
    SlhSigner[] ss;
    bytes[] calls;          // verify(hash, sig), ready to send
    uint256[] cost;         // what an honest verify uses, measured from outside
    uint256[] need;         // the least gas that gets a yes

    function setUp() public {
        V[] memory m = vectors();
        for (uint256 i = 0; i < m.length; i++) {
            vs.push(m[i]);
            SlhSigner s = new SlhSigner(m[i].seed, m[i].root, m[i].fast);
            ss.push(s);
            bytes memory c = abi.encodeCall(SlhSigner.verify, (m[i].hash, m[i].sig));
            calls.push(c);
            askGas(address(s), c, 30_000_000);                  // warm the account
            uint256 g = gasleft();
            (, bool yes) = askGas(address(s), c, 30_000_000);
            g -= gasleft();
            assertTrue(yes);
            cost.push(g);
            uint256 lo = 0;                                     // never yes at lo (0 gas runs nothing)
            uint256 hi = g;
            while (hi - lo > 1) {
                uint256 mid = (lo + hi) / 2;
                (, yes) = askGas(address(s), c, mid);
                if (yes) hi = mid; else lo = mid;
            }
            need.push(hi);
        }
    }

    /// The least gas for a yes is the whole honest cost, not some shortcut.
    function test_low_gas_needs_it_all() public view {
        for (uint256 i = 0; i < 6; i++) {
            console.log(vs[i].fast ? "128f: honest cost, least gas for yes" : "128s: honest cost, least gas for yes", cost[i], need[i]);
            assertLe(need[i], cost[i]);
            assertGt(need[i] + 3000, cost[i]);      // the gap is the measuring around the call
            assertGt(need[i], vs[i].fast ? 2_000_000 : 700_000);
        }
    }

    /// The good signature, below need: never yes. `spread` levels across 0..need, every level in the last
    /// `dense` below need, and every 25 gas up to 3,000. At need and just above: yes.
    function low(uint256 i, uint256 spread, uint256 dense) internal view {
        address s = address(ss[i]);
        bytes memory c = calls[i];
        uint256 n = need[i];
        uint256 tried;
        for (uint256 k = 0; k < spread; k++) {
            uint256 g = (n * k) / spread + uint256(keccak256(abi.encode(i, k))) % (n / spread);
            (, bool yes) = askGas(s, c, g);
            assertFalse(yes, "yes with too little gas");
            tried++;
        }
        for (uint256 g = n - dense; g < n; g++) {
            (, bool yes) = askGas(s, c, g);
            assertFalse(yes, "yes just under the least gas");
            tried++;
        }
        for (uint256 g = 0; g < 3000; g += 25) {
            (, bool yes) = askGas(s, c, g);
            assertFalse(yes, "yes with almost no gas");
            tried++;
        }
        for (uint256 g = n; g < n + 16; g++) {
            (, bool yes) = askGas(s, c, g);
            assertTrue(yes, "no with enough gas");
        }
        console.log(vs[i].fast ? "128f" : "128s", "gas levels below the least, all refused:", tried);
    }

    function test_low_gas_0() public view { low(0, 400, 200); }
    function test_low_gas_1() public view { low(1, 400, 200); }
    function test_low_gas_2() public view { low(2, 400, 200); }
    function test_low_gas_3() public view { low(3, 200, 120); }
    function test_low_gas_4() public view { low(4, 200, 120); }
    function test_low_gas_5() public view { low(5, 200, 120); }

    /// A signature with one bit wrong (in R, in the FORS part, in the last layer): never yes, at `levels`
    /// gas levels from 0 to one and a half times the honest cost, and with plenty.
    function bad(uint256 i, uint256 levels) internal view {
        address s = address(ss[i]);
        uint256 top = (cost[i] * 3) / 2;
        uint256 len = vs[i].sig.length;
        uint256[3] memory bits = [uint256(5), 8 * 1000 + 3, 8 * len - 1];
        uint256 tried;
        for (uint256 b = 0; b < 3; b++) {
            bytes memory sig = vs[i].sig;
            flip(sig, bits[b]);
            bytes memory c = abi.encodeCall(SlhSigner.verify, (vs[i].hash, sig));
            for (uint256 k = 0; k <= levels; k++) {
                uint256 g = k == levels ? 30_000_000 : (top * k) / levels + uint256(keccak256(abi.encode(i, b, k))) % (top / levels);
                (, bool yes) = askGas(s, c, g);
                assertFalse(yes, "yes to a bad signature");
                tried++;
            }
        }
        console.log(vs[i].fast ? "128f" : "128s", "gas levels on bad signatures, all refused:", tried);
    }

    function test_bad_any_gas_0() public view { bad(0, 150); }
    function test_bad_any_gas_1() public view { bad(1, 150); }
    function test_bad_any_gas_2() public view { bad(2, 150); }
    function test_bad_any_gas_3() public view { bad(3, 70); }
    function test_bad_any_gas_4() public view { bad(4, 70); }
    function test_bad_any_gas_5() public view { bad(5, 70); }

    /// Any vector, any gas: yes exactly when the gas is at least need. A bad signature: never.
    function testFuzz_gas(uint256 pick, uint256 gas_, uint256 bit) public view {
        uint256 i = pick % 6;
        gas_ = bound(gas_, 0, need[i] + need[i] / 8);
        (, bool yes) = askGas(address(ss[i]), calls[i], gas_);
        assertEq(yes, gas_ >= need[i], "yes must mean enough gas");
        bytes memory sig = vs[i].sig;
        flip(sig, bit % (8 * sig.length));
        (, yes) = askGas(address(ss[i]), abi.encodeCall(SlhSigner.verify, (vs[i].hash, sig)), gas_);
        assertFalse(yes, "yes to a bad signature");
    }

    // The SHA-256 precompile, broken. Foundry won't put code at address 2 (vm.etch refuses a precompile),
    // so its calls are answered by vm.mockCall instead. A mock matches every call whose data starts with
    // the bytes given: "" is every call.

    function refusedAll(string memory what) internal view {
        for (uint256 i = 0; i < 6; i++) {
            (bool ran, bool yes) = askGas(address(ss[i]), calls[i], 30_000_000);
            assertTrue(ran, what);
            assertFalse(yes, what);
            bytes memory sig = vs[i].sig;
            flip(sig, 8 * 2000 + i);
            assertFalse(ss[i].verify(vs[i].hash, sig), what);
            assertEq(ss[i].isValidSignature(vs[i].hash, vs[i].sig), bytes4(0xffffffff), what);
        }
    }

    /// An empty account at address 2: every call "works" and gives nothing back.
    function test_sha256_empty_account() public {
        vm.mockCall(SHA256, bytes(""), bytes(""));
        refusedAll("empty account");
    }

    /// Every call fails.
    function test_sha256_reverts() public {
        vm.mockCallRevert(SHA256, bytes(""), bytes(""));
        refusedAll("reverts");
    }

    /// Every call gives back the same wrong thing: zeros, ones, too short, too long, one byte.
    function test_sha256_garbage() public {
        bytes[6] memory out = [
            abi.encode(bytes32(0)),
            abi.encode(bytes32(type(uint256).max)),
            abi.encode(keccak256("garbage")),
            bytes(hex"0123456789abcdef0123456789abcdef"),                                // 16 bytes
            abi.encode(keccak256("a"), keccak256("b")),                                   // 64 bytes
            bytes(hex"01")
        ];
        for (uint256 n = 0; n < out.length; n++) {
            vm.mockCall(SHA256, bytes(""), out[n]);
            refusedAll("garbage");
            vm.clearMockedCalls();
        }
    }

    /// One part of the hashing is broken, the rest is real: the message digest (3 calls), or every hash
    /// under one hypertree layer (layer 0 has the FORS hashes too). Broken three ways: fails, gives nothing,
    /// gives zeros. One failed call must not be forgotten by the end.
    function test_sha256_one_part_broken() public {
        uint256 tried;
        for (uint256 i = 0; i < 6; i++) {
            V memory v = vs[i];
            uint256 layers = v.fast ? 22 : 7;
            for (uint256 part = 0; part <= layers; part++) {
                // the digest calls start R | PK.seed; a tweaked hash starts PK.seed | 48 zeros | layer
                bytes memory start = part == layers
                    ? abi.encodePacked(bytes16(v.sig), v.seed)
                    : abi.encodePacked(v.seed, bytes16(0), bytes32(0), uint8(part));
                for (uint256 how = 0; how < 3; how++) {
                    if (how == 0) vm.mockCallRevert(SHA256, start, bytes(""));
                    else vm.mockCall(SHA256, start, how == 1 ? bytes("") : abi.encode(bytes32(0)));
                    (bool ran, bool yes) = askGas(address(ss[i]), calls[i], 30_000_000);
                    assertTrue(ran);
                    assertFalse(yes, "yes with part of SHA-256 broken");
                    vm.clearMockedCalls();
                    tried++;
                }
            }
            (, bool back) = askGas(address(ss[i]), calls[i], 30_000_000);
            assertTrue(back, "the real precompile is back");
        }
        console.log("ways of breaking part of SHA-256, all refused:", tried);
    }
}
