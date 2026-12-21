// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Jeton ERC-20 de test, utilisé par les bancs d'essai (jamais déployé ailleurs).
pragma solidity ^0.8.24;
import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
contract MockToken is ERC20 {
    constructor() ERC20("Mock", "MOCK") {}
    function mint(address to, uint256 amount) external { _mint(to, amount); }
}
