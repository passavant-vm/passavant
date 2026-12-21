// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// PivotHostStorage — le même interpréteur que PivotHost, pour les chaînes dont la machine
// n'a ni CREATE avec un code arbitraire ni EXTCODECOPY (Polkadot : PolkaVM, compilateur resolc).
// Seule différence : les octets d'un programme sont rangés dans le stockage du contrat.
// Plus coûteux à lire sur une EVM classique ; à n'utiliser que là où PivotHost ne compile pas.
pragma solidity ^0.8.24;

import {PivotHostBase} from "./PivotHostBase.sol";

contract PivotHostStorage is PivotHostBase {
    mapping(uint256 => bytes) private _programs;

    constructor(uint256 fee_) PivotHostBase(fee_) {}

    function _put(uint256 id, bytes calldata program) internal override returns (address) {
        _programs[id] = program;
        return address(this);
    }

    function _load(uint256 id) internal view override returns (bytes memory code) {
        code = _programs[id];
        if (code.length == 0) revert UnknownProgram();
    }
}
